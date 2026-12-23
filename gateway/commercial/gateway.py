"""Authenticated HTTP/1.1 WebSocket gateway in front of the loopback backend.

Every request is validated before the upstream is contacted: only health
probes and strict ``GET /tunnel`` upgrades with exactly one
``X-Orbit-Auth: hyaena-auth-v1...`` header are accepted. The token is verified
locally, then plan/revocation/quota policy is applied. The auth header is
stripped before the head is forwarded and free-plan bytes are counted in both
directions (handshake included) before each write, so the quota is never
overshot.

No token, request or target is logged.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import os
import re
import signal
import sys
import time
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass
from typing import Any

from .auth import AuthError, verify_token
from .keyring import load_public_keys
from .state import FREE_QUOTA_BYTES, Decision, StateStore, validate_node_url

MAX_HEADER_BYTES = 32 * 1024
HEADER_TIMEOUT = 10.0
CONNECT_TIMEOUT = 5.0
HEALTH_TIMEOUT = 2.0
HEALTH_CACHE_SECONDS = 1.0
MAX_CONNECTIONS = 256
# A small reserve of short-lived probe slots keeps ``/healthz`` answerable
# when every normal connection slot is busy, for example because idle
# pre-handshake sockets hold the cap. Probe slots never serve a tunnel and
# never count as normal connections.
MAX_HEALTH_PROBES = 8
HEALTH_PROBE_TIMEOUT = 2.0
READ_CHUNK = 16 * 1024
DEFAULT_REVOCATION_INTERVAL = 5.0
WS_PATH = "/tunnel"
AUTH_HEADER = "X-Orbit-Auth"
DEFAULT_PORT = 8080

RESPONSE_UNAUTHORIZED = (
    b"HTTP/1.1 401 Unauthorized\r\n"
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n"
    b"Cache-Control: no-store\r\n\r\n"
)
RESPONSE_FORBIDDEN = (
    b"HTTP/1.1 403 Forbidden\r\n"
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n"
    b"Cache-Control: no-store\r\n\r\n"
)
RESPONSE_BAD_GATEWAY = (
    b"HTTP/1.1 502 Bad Gateway\r\n"
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n"
    b"Cache-Control: no-store\r\n\r\n"
)
RESPONSE_UNAVAILABLE = (
    b"HTTP/1.1 503 Service Unavailable\r\n"
    b"Content-Length: 0\r\n"
    b"Connection: close\r\n"
    b"Cache-Control: no-store\r\n\r\n"
)

_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")
_HEALTH_VERSIONS = ("HTTP/1.0", "HTTP/1.1")


class BadRequest(Exception):
    """The request head is malformed or exceeds the limits."""


@dataclass(frozen=True)
class _Request:
    method: str
    target: str
    version: str
    headers: Mapping[str, list[str]]
    head: bytes


def resolve_port(environ: Mapping[str, str] | None = None) -> int:
    """Return APP_PORT > PORT > 8080."""
    env = os.environ if environ is None else environ
    for name in ("APP_PORT", "PORT"):
        raw = env.get(name)
        if raw is None or raw == "":
            continue
        if not raw.isascii() or not raw.isdigit():
            raise ValueError(f"{name} must be an integer between 1 and 65535")
        port = int(raw)
        if not 1 <= port <= 65535:
            raise ValueError(f"{name} must be an integer between 1 and 65535")
        return port
    return DEFAULT_PORT


def validate_bind(value: str) -> str:
    """Allow loopback or wildcard binds for the public gateway listener."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("bind address must be an IP address") from None
    if not (address.is_loopback or address.is_unspecified):
        raise ValueError("bind address must be loopback or wildcard")
    return str(address)


async def _close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    with contextlib.suppress(Exception):
        writer.close()
    with contextlib.suppress(Exception, asyncio.CancelledError):
        await writer.wait_closed()


async def _probe_tcp(host: str, port: int, timeout: float) -> bool:
    writer: asyncio.StreamWriter | None = None
    try:
        _, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=timeout
        )
        return True
    except (OSError, asyncio.TimeoutError):
        return False
    finally:
        await _close_writer(writer)


async def _send(writer: asyncio.StreamWriter, data: bytes) -> None:
    with contextlib.suppress(ConnectionError, OSError):
        writer.write(data)
        await writer.drain()


def _response(status: str, body: bytes) -> bytes:
    return (
        f"HTTP/1.1 {status}\r\n"
        f"Content-Length: {len(body)}\r\n"
        "Connection: close\r\n"
        "Cache-Control: no-store\r\n\r\n"
    ).encode("ascii") + body


async def _read_head(
    reader: asyncio.StreamReader, timeout: float = HEADER_TIMEOUT
) -> tuple[bytes, bytes]:
    async def _read() -> tuple[bytes, bytes]:
        data = bytearray()
        while True:
            marker = data.find(b"\r\n\r\n")
            if marker != -1:
                end = marker + 4
                if end > MAX_HEADER_BYTES:
                    raise BadRequest
                return bytes(data[:end]), bytes(data[end:])
            if len(data) >= MAX_HEADER_BYTES:
                raise BadRequest
            chunk = await reader.read(min(4096, MAX_HEADER_BYTES + 1 - len(data)))
            if not chunk:
                raise BadRequest
            data.extend(chunk)

    return await asyncio.wait_for(_read(), timeout=timeout)


def _parse_head(head: bytes) -> _Request:
    if not head.endswith(b"\r\n\r\n"):
        raise BadRequest
    lines = head[:-4].split(b"\r\n")
    if not lines or not lines[0]:
        raise BadRequest
    try:
        request_line = lines[0].decode("ascii")
    except UnicodeDecodeError:
        raise BadRequest from None
    parts = request_line.split(" ")
    if len(parts) != 3 or not all(parts):
        raise BadRequest
    method, target, version = parts
    headers: dict[str, list[str]] = {}
    for line in lines[1:]:
        if not line or line[:1] in (b" ", b"\t") or b":" not in line:
            raise BadRequest
        raw_name, raw_value = line.split(b":", 1)
        try:
            name = raw_name.decode("ascii")
            value = raw_value.decode("ascii").strip(" \t")
        except UnicodeDecodeError:
            raise BadRequest from None
        if not _HEADER_NAME_RE.fullmatch(name):
            raise BadRequest
        if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value):
            raise BadRequest
        headers.setdefault(name.lower(), []).append(value)
    return _Request(
        method=method, target=target, version=version, headers=headers, head=head
    )


def _is_health_request(request: _Request) -> bool:
    if request.version not in _HEALTH_VERSIONS:
        return False
    if request.target == "/":
        return request.method == "GET"
    if request.target == "/healthz":
        return request.method in ("GET", "OPTIONS")
    return False


def _auth_token(request: _Request) -> str | None:
    values = request.headers.get(AUTH_HEADER.lower(), [])
    if len(values) != 1:
        return None
    token = values[0]
    if (
        not token
        or len(token) > 4096
        or not token.isascii()
        or any(not 0x21 <= ord(ch) <= 0x7E for ch in token)
    ):
        return None
    return token


def _is_tunnel_request(request: _Request) -> bool:
    if (
        request.method != "GET"
        or request.target != WS_PATH
        or request.version != "HTTP/1.1"
    ):
        return False
    upgrades = request.headers.get("upgrade", [])
    if len(upgrades) != 1 or upgrades[0].strip().lower() != "websocket":
        return False
    connection_tokens = {
        token.strip().lower()
        for value in request.headers.get("connection", [])
        for token in value.split(",")
        if token.strip()
    }
    if "upgrade" not in connection_tokens:
        return False
    return _auth_token(request) is not None


def strip_auth_header(head: bytes) -> bytes:
    """Remove every X-Orbit-Auth header line, preserving all other bytes."""
    lines = head[:-4].split(b"\r\n")
    kept = [lines[0]]
    for line in lines[1:]:
        name = line.split(b":", 1)[0].strip().lower()
        if name == AUTH_HEADER.lower().encode("ascii"):
            continue
        kept.append(line)
    return b"\r\n".join(kept) + b"\r\n\r\n"


class _Session:
    """An established tunnel watched by the revocation task."""

    __slots__ = ("acct", "dev", "fallback_plan", "exp", "closed", "_writers")

    def __init__(
        self,
        acct: str,
        dev: str,
        fallback_plan: str,
        exp: int,
        *writers: asyncio.StreamWriter,
    ) -> None:
        self.acct = acct
        self.dev = dev
        self.fallback_plan = fallback_plan
        self.exp = exp
        self.closed = asyncio.Event()
        self._writers = list(writers)

    def close(self) -> None:
        self.closed.set()
        for writer in self._writers:
            with contextlib.suppress(Exception):
                writer.close()


class Gateway:
    """Token-verifying WS proxy; inject state, keyring and backend for tests."""

    def __init__(
        self,
        backend_port: int,
        state: StateStore,
        keyring: Mapping[str, Any],
        *,
        backend_host: str = "127.0.0.1",
        max_connections: int = MAX_CONNECTIONS,
        max_health_probes: int = MAX_HEALTH_PROBES,
        header_timeout: float = HEADER_TIMEOUT,
        health_probe_timeout: float = HEALTH_PROBE_TIMEOUT,
        connect_timeout: float = CONNECT_TIMEOUT,
        health_timeout: float = HEALTH_TIMEOUT,
        health_cache_seconds: float = HEALTH_CACHE_SECONDS,
        read_chunk: int = READ_CHUNK,
        revocation_interval: float = DEFAULT_REVOCATION_INTERVAL,
        clock: Callable[[], float] = time.time,
        backend_health: Callable[[], Awaitable[bool]] | None = None,
    ) -> None:
        if not 1 <= int(backend_port) <= 65535:
            raise ValueError("backend port must be 1-65535")
        if max_connections < 1:
            raise ValueError("max connections must be positive")
        if max_health_probes < 1:
            raise ValueError("max health probes must be positive")
        if health_probe_timeout <= 0:
            raise ValueError("health probe timeout must be positive")
        if read_chunk < 1:
            raise ValueError("read chunk must be positive")
        self.backend_host = backend_host
        self.backend_port = int(backend_port)
        self.state = state
        self.keyring = keyring
        self.max_connections = max_connections
        self.max_health_probes = max_health_probes
        self.health_probe_timeout = health_probe_timeout
        self.header_timeout = header_timeout
        self.connect_timeout = connect_timeout
        self.health_timeout = health_timeout
        self.health_cache_seconds = health_cache_seconds
        self.read_chunk = read_chunk
        self.revocation_interval = revocation_interval
        self.clock = clock
        self.backend_health = backend_health
        self.active_connections = 0
        self.active_health_probes = 0
        self._health_ok = False
        self._health_checked_at: float | None = None
        self._sessions: set[_Session] = set()
        self._writers: set[asyncio.StreamWriter] = set()
        self._handler_tasks: set[asyncio.Task] = set()
        self._server: asyncio.AbstractServer | None = None
        self._revocation_task: asyncio.Task | None = None
        self._closing = False

    # --------------------------------------------------------------- health

    async def _probe_backend(self) -> bool:
        if self.backend_health is not None:
            try:
                return bool(await self.backend_health())
            except Exception:
                return False
        return await _probe_tcp(
            self.backend_host, self.backend_port, self.health_timeout
        )

    async def _backend_healthy(self) -> bool:
        now = asyncio.get_running_loop().time()
        if (
            self._health_checked_at is not None
            and now - self._health_checked_at < self.health_cache_seconds
        ):
            return self._health_ok
        ok = await self._probe_backend()
        self._health_ok = ok
        self._health_checked_at = asyncio.get_running_loop().time()
        return ok

    async def _handle_health(self, writer: asyncio.StreamWriter) -> None:
        if await self._backend_healthy():
            await _send(writer, _response("200 OK", b"ok\n"))
        else:
            await _send(writer, _response("503 Service Unavailable", b"unavailable\n"))

    async def _serve_health_probe(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Answer a health probe while every normal connection slot is busy.

        A bounded reserve of short-lived slots keeps ``/healthz`` responsive
        when idle pre-handshake sockets hold the connection cap. A probe slot
        never serves a tunnel, never counts as a normal connection and is
        released in ``finally``; a non-health or silent request gets the same
        minimal ``503`` as any excess connection.
        """
        if self.active_health_probes >= self.max_health_probes:
            await _send(writer, RESPONSE_UNAVAILABLE)
            return
        self.active_health_probes += 1
        try:
            try:
                head, _ = await _read_head(
                    reader, timeout=self.health_probe_timeout
                )
                request = _parse_head(head)
            except (BadRequest, asyncio.TimeoutError, OSError, UnicodeError):
                await _send(writer, RESPONSE_UNAVAILABLE)
                return
            if not _is_health_request(request):
                await _send(writer, RESPONSE_UNAVAILABLE)
                return
            await self._handle_health(writer)
        finally:
            self.active_health_probes -= 1

    # -------------------------------------------------------------- counting

    async def _write_counted(
        self, session: _Session, writer: asyncio.StreamWriter, data: bytes
    ) -> bool:
        if not data:
            return True
        if session.closed.is_set():
            return False
        now = self.clock()
        # The token expiry and the current plan are re-checked before every
        # write; the handshake-time values are only a fallback.
        if now >= session.exp:
            return False
        plan = self.state.effective_plan(session.acct, session.fallback_plan, now)
        if plan != "premium":
            period = self.state.current_period(now)
            used = self.state.used(session.acct, period)
            if used + len(data) > FREE_QUOTA_BYTES:
                return False
            try:
                self.state.charge_delta(session.acct, period, len(data))
            except ValueError:
                return False
        try:
            writer.write(data)
            await writer.drain()
        except (ConnectionError, OSError):
            return False
        return True

    # ---------------------------------------------------------------- tunnel

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        session: _Session,
    ) -> None:
        async def pump(
            reader: asyncio.StreamReader, writer: asyncio.StreamWriter
        ) -> None:
            try:
                while True:
                    data = await reader.read(self.read_chunk)
                    if not data:
                        break
                    if not await self._write_counted(session, writer, data):
                        break
            except (ConnectionError, OSError, asyncio.IncompleteReadError):
                pass
            finally:
                session.close()

        await asyncio.gather(
            pump(client_reader, upstream_writer),
            pump(upstream_reader, client_writer),
            return_exceptions=True,
        )

    async def _handle_tunnel(
        self,
        request: _Request,
        token: str,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
        leftover: bytes,
    ) -> None:
        try:
            claims = verify_token(token, self.keyring, now=self.clock())
        except (AuthError, ValueError):
            await _send(writer, RESPONSE_UNAUTHORIZED)
            return
        decision = self.state.allow_new(claims.acct, claims.sub, claims.plan)
        if decision is Decision.UNAUTHORIZED:
            await _send(writer, RESPONSE_UNAUTHORIZED)
            return
        if decision is Decision.QUOTA:
            await _send(writer, RESPONSE_FORBIDDEN)
            return
        try:
            upstream_reader, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection(self.backend_host, self.backend_port),
                timeout=self.connect_timeout,
            )
        except (OSError, asyncio.TimeoutError):
            await _send(writer, RESPONSE_BAD_GATEWAY)
            return
        session = _Session(
            claims.acct,
            claims.sub,
            claims.plan,
            claims.exp,
            writer,
            upstream_writer,
        )
        self._sessions.add(session)
        try:
            head = strip_auth_header(request.head)
            if not await self._write_counted(session, upstream_writer, head):
                return
            if leftover and not await self._write_counted(
                session, upstream_writer, leftover
            ):
                return
            await self._relay(
                reader, writer, upstream_reader, upstream_writer, session
            )
        finally:
            self._sessions.discard(session)
            session.close()
            await _close_writer(upstream_writer)

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        """Serve one client connection; never raises for request errors."""
        task = asyncio.current_task()
        if task is not None:
            self._handler_tasks.add(task)
        self._writers.add(writer)
        try:
            if self._closing:
                return
            # Reserve the connection slot before reading the request head so
            # idle pre-handshake sockets cannot pile up beyond the cap for a
            # full header timeout each.
            if self.active_connections >= self.max_connections:
                await self._serve_health_probe(reader, writer)
                return
            self.active_connections += 1
            try:
                try:
                    head, leftover = await _read_head(reader)
                    request = _parse_head(head)
                except (BadRequest, asyncio.TimeoutError, OSError, UnicodeError):
                    await _send(writer, RESPONSE_UNAUTHORIZED)
                    return
                if _is_health_request(request):
                    await self._handle_health(writer)
                    return
                if not _is_tunnel_request(request):
                    await _send(writer, RESPONSE_UNAUTHORIZED)
                    return
                token = _auth_token(request)
                if token is None:
                    await _send(writer, RESPONSE_UNAUTHORIZED)
                    return
                await self._handle_tunnel(request, token, reader, writer, leftover)
            finally:
                self.active_connections -= 1
        except asyncio.CancelledError:
            raise
        except Exception:
            pass
        finally:
            self._writers.discard(writer)
            if task is not None:
                self._handler_tasks.discard(task)
            await _close_writer(writer)

    # ------------------------------------------------------------- lifecycle

    async def start(self, host: str = "127.0.0.1", port: int = 0) -> int:
        """Start listening and the 5-second revocation watcher."""
        if self._server is not None or self._closing:
            raise RuntimeError("gateway already started or closed")
        self._server = await asyncio.start_server(
            self.handle,
            host=host,
            port=port,
            limit=MAX_HEADER_BYTES * 2,
            backlog=128,
        )
        self._revocation_task = asyncio.create_task(self._revocation_loop())
        sockets = self._server.sockets or ()
        return int(sockets[0].getsockname()[1]) if sockets else int(port)

    async def _revocation_loop(self) -> None:
        while not self._closing:
            await asyncio.sleep(self.revocation_interval)
            now = self.clock()
            for session in list(self._sessions):
                try:
                    revoked = (
                        self.state.device_revoked(session.dev)
                        or self.state.account_inactive(session.acct)
                        or now >= session.exp
                    )
                except ValueError:
                    revoked = True
                if revoked:
                    session.close()

    async def close(self) -> None:
        """Stop listening, stop the watcher and close every connection."""
        self._closing = True
        task, self._revocation_task = self._revocation_task, None
        if task is not None:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
        server, self._server = self._server, None
        if server is not None:
            server.close()
        # Close tunnels and writers before waiting for the server: on Python
        # 3.12+ wait_closed() waits for active connections, so an idle open
        # tunnel would otherwise block shutdown until the supervisor kills it.
        for session in list(self._sessions):
            session.close()
        self._sessions.clear()
        for writer in list(self._writers):
            with contextlib.suppress(Exception):
                writer.close()
        if server is not None:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(server.wait_closed(), timeout=1.0)
        current = asyncio.current_task()
        pending = [task for task in self._handler_tasks if task is not current]
        if pending:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(
                    asyncio.gather(*pending, return_exceptions=True), timeout=2.0
                )


async def _serve(args: argparse.Namespace, keyring: Mapping[str, Any]) -> None:
    store = StateStore(
        os.environ["HYAENA_NODE_URL"],
        os.environ["HYAENA_NODE_KEY"],
        state_file=args.state_file,
    )
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    await store.start()
    gateway = Gateway(args.upstream_port, store, keyring)
    try:
        await gateway.start(args.listen, args.port)
        await stop.wait()
    finally:
        await gateway.close()
        await store.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Hyaena Commercial gateway")
    parser.add_argument("--listen", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=None)
    parser.add_argument("--upstream-port", type=int, required=True)
    parser.add_argument("--token-keys", required=True)
    parser.add_argument("--state-file", default=None)
    args = parser.parse_args(argv)
    try:
        args.listen = validate_bind(args.listen)
        args.port = resolve_port(os.environ) if args.port is None else args.port
        if not 1 <= args.port <= 65535:
            raise ValueError("port must be between 1 and 65535")
        if not 1 <= args.upstream_port <= 65535:
            raise ValueError("upstream port must be between 1 and 65535")
        if args.port == args.upstream_port:
            raise ValueError("public and upstream ports must differ")
        keyring = load_public_keys(args.token_keys)
        if not os.environ.get("HYAENA_NODE_URL") or not os.environ.get(
            "HYAENA_NODE_KEY"
        ):
            raise ValueError("HYAENA_NODE_URL and HYAENA_NODE_KEY are required")
        validate_node_url(os.environ["HYAENA_NODE_URL"])
    except (ValueError, AuthError) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2
    try:
        asyncio.run(_serve(args, keyring))
    except KeyboardInterrupt:
        return 0
    except OSError:
        print("Error: gateway could not start", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
