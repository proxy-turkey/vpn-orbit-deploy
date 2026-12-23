#!/usr/bin/env python3
"""Flux Orbit genel ağ geçidi: imzalı el sıkışma kontrolü ve loopback WS vekili.

Yalnızca geçerli `X-Orbit-Auth` belirteci taşıyan GET + Upgrade: websocket
isteğini tam `/tunnel` yolunda, önce arka uca bağlanmadan doğrular; ardından
127.0.0.1 üzerindeki VMess/WS arka ucuna ham HTTP isteğini ve çift yönlü
baytları aktarır. Belirteç veya sır hiçbir zaman loglanmaz.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import re
import signal
import sys
from collections.abc import Awaitable, Callable, Mapping
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import orbit_auth  # noqa: E402
import orbitlib  # noqa: E402

MAX_HEADER_BYTES = 32 * 1024
HEADER_TIMEOUT = 10.0
CONNECT_TIMEOUT = 5.0
HEALTH_TIMEOUT = 2.0
MAX_CONNECTIONS = 128
READ_CHUNK = 65536
# FDM'in HAProxy'si uygulamaları varsayılan olarak HTTP/1.0 ile yoklar
# (`GET / HTTP/1.0`; bazı sürümlerde `OPTIONS / HTTP/1.0`) ve 2xx/3xx dışındaki
# yanıtta sunucuyu DOWN işaretler. Bu yollar için HTTP/1.0 kabul edilir;
# yükseltme (upgrade) yolları HTTP/1.1 istemeye devam eder.
HEALTH_PATHS = ("/", "/healthz")
HEALTH_METHODS = ("GET", "OPTIONS")
HEALTH_VERSIONS = ("HTTP/1.0", "HTTP/1.1")
IPV6_DIAG_PATH = "/_diag/ipv6"
IPV6_DIAG_PORT = 443
IPV6_DIAG_TIMEOUT = 3.0
IPV6_DIAG_TARGETS = (
    ("cloudflare", "2606:4700:4700::1111"),
    ("google", "2001:4860:4860::8888"),
)
_HEADER_NAME_RE = re.compile(r"^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$")

RESPONSE_UNAUTHORIZED = (
    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
)
RESPONSE_BAD_GATEWAY = (
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
)


class BadRequest(Exception):
    """İstek başlığı ayrıştırılamadı veya sınırları aştı."""


async def _close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    with contextlib.suppress(Exception):
        writer.close()
    with contextlib.suppress(Exception, asyncio.CancelledError):
        await writer.wait_closed()


async def _probe_tcp(host: str, port: int, timeout: float) -> bool:
    """TCP bağlantısı kurup hemen kapatarak hedefe erişilebilirliği döndürür."""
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


async def _send_bytes(writer: asyncio.StreamWriter, data: bytes) -> None:
    try:
        writer.write(data)
        await writer.drain()
    except (ConnectionError, OSError):
        pass


async def _send_response(
    writer: asyncio.StreamWriter,
    status: str,
    body: bytes,
    *,
    content_type: str | None = None,
) -> None:
    lines = [
        f"HTTP/1.1 {status}",
        f"Content-Length: {len(body)}",
        "Connection: close",
        "Cache-Control: no-store",
    ]
    if content_type is not None:
        lines.append(f"Content-Type: {content_type}")
    head = ("\r\n".join(lines) + "\r\n\r\n").encode("ascii")
    await _send_bytes(writer, head + body)


async def _read_head(reader: asyncio.StreamReader) -> tuple[bytes, bytes]:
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

    return await asyncio.wait_for(_read(), timeout=HEADER_TIMEOUT)


def _parse_head(head: bytes) -> tuple[str, str, str, dict[str, list[str]]]:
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
    return method, target, version, headers


def _is_health_request(method: str, target: str, version: str) -> bool:
    """HAProxy/FDM sağlık yoklamasını kabul eder (HTTP/1.0 veya 1.1).

    HTTP/1.0 yükseltme desteklemez; bu yüzden tolerans yalnızca yan etkisiz
    sağlık yolları içindir. `/tunnel` el sıkışması hâlâ tam HTTP/1.1 ister.
    """
    return (
        target in HEALTH_PATHS
        and method in HEALTH_METHODS
        and version in HEALTH_VERSIONS
    )


class Gateway:
    """Doğrulanmış WS isteklerini loopback VMess arka ucuna aktaran vekil."""

    def __init__(
        self,
        upstream_port: int,
        keys: Mapping[str, object],
        *,
        max_connections: int | None = None,
        ipv6_probe: Callable[[str, int, float], Awaitable[bool]] | None = None,
    ) -> None:
        self.upstream_port = upstream_port
        self.keys = keys
        self.max_connections = (
            MAX_CONNECTIONS if max_connections is None else max_connections
        )
        self.ipv6_probe = _probe_tcp if ipv6_probe is None else ipv6_probe
        self.active_connections = 0

    async def _handle_health(self, writer: asyncio.StreamWriter) -> None:
        healthy = False
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            _, upstream_writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", self.upstream_port),
                timeout=HEALTH_TIMEOUT,
            )
            healthy = True
        except (OSError, asyncio.TimeoutError):
            healthy = False
        finally:
            await _close_writer(upstream_writer)
        if healthy:
            await _send_response(writer, "200 OK", b"ok\n")
        else:
            await _send_response(writer, "503 Service Unavailable", b"unavailable\n")

    def _valid_auth(self, headers: Mapping[str, list[str]]) -> bool:
        auth_values = headers.get(orbitlib.AUTH_HEADER.lower(), [])
        if len(auth_values) != 1:
            return False
        try:
            orbit_auth.verify_token(auth_values[0], self.keys)
        except (orbit_auth.AuthError, ValueError):
            return False
        return True

    def _authorized_request(
        self,
        method: str,
        target: str,
        version: str,
        headers: Mapping[str, list[str]],
    ) -> bool:
        if method != "GET" or target != orbitlib.WS_PATH or version != "HTTP/1.1":
            return False
        upgrades = headers.get("upgrade", [])
        if len(upgrades) != 1 or upgrades[0].strip().lower() != "websocket":
            return False
        return self._valid_auth(headers)

    def _authorized_diag_request(
        self,
        method: str,
        target: str,
        version: str,
        headers: Mapping[str, list[str]],
    ) -> bool:
        if method != "GET" or target != IPV6_DIAG_PATH or version != "HTTP/1.1":
            return False
        return self._valid_auth(headers)

    async def _probe_ipv6(self) -> dict[str, object]:
        async def probe_one(host: str) -> bool:
            try:
                return bool(
                    await self.ipv6_probe(host, IPV6_DIAG_PORT, IPV6_DIAG_TIMEOUT)
                )
            except Exception:
                return False

        results = await asyncio.gather(
            *(probe_one(host) for _, host in IPV6_DIAG_TARGETS)
        )
        targets = {
            name: ("reachable" if ok else "unreachable")
            for (name, _), ok in zip(IPV6_DIAG_TARGETS, results)
        }
        return {"ipv6": any(results), "targets": targets}

    async def _handle_ipv6_diag(self, writer: asyncio.StreamWriter) -> None:
        body = json.dumps(await self._probe_ipv6(), separators=(",", ":")).encode(
            "ascii"
        )
        await _send_response(writer, "200 OK", body, content_type="application/json")

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
    ) -> None:
        async def pump_and_close_peer(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
            peer: asyncio.StreamWriter,
        ) -> None:
            try:
                while True:
                    data = await reader.read(READ_CHUNK)
                    if not data:
                        break
                    writer.write(data)
                    await writer.drain()
            except (ConnectionError, OSError, asyncio.IncompleteReadError):
                pass
            finally:
                with contextlib.suppress(Exception):
                    if not writer.is_closing():
                        writer.close()
                with contextlib.suppress(Exception):
                    if not peer.is_closing():
                        peer.close()

        await asyncio.gather(
            pump_and_close_peer(client_reader, upstream_writer, client_writer),
            pump_and_close_peer(upstream_reader, client_writer, upstream_writer),
            return_exceptions=True,
        )

    async def handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self.active_connections >= self.max_connections:
            await _close_writer(writer)
            return
        self.active_connections += 1
        upstream_writer: asyncio.StreamWriter | None = None
        try:
            try:
                head, leftover = await _read_head(reader)
                method, target, version, headers = _parse_head(head)
            except (BadRequest, asyncio.TimeoutError, OSError, UnicodeError):
                await _send_bytes(writer, RESPONSE_UNAUTHORIZED)
                return

            if _is_health_request(method, target, version):
                await self._handle_health(writer)
                return

            if method == "GET" and target == IPV6_DIAG_PATH:
                if not self._authorized_diag_request(method, target, version, headers):
                    await _send_bytes(writer, RESPONSE_UNAUTHORIZED)
                    return
                await self._handle_ipv6_diag(writer)
                return

            if not self._authorized_request(method, target, version, headers):
                await _send_bytes(writer, RESPONSE_UNAUTHORIZED)
                return

            try:
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", self.upstream_port),
                    timeout=CONNECT_TIMEOUT,
                )
            except (OSError, asyncio.TimeoutError):
                await _send_bytes(writer, RESPONSE_BAD_GATEWAY)
                return

            try:
                upstream_writer.write(head)
                if leftover:
                    upstream_writer.write(leftover)
                await upstream_writer.drain()
            except (ConnectionError, OSError):
                return

            await self._relay(reader, writer, upstream_reader, upstream_writer)
        except asyncio.CancelledError:
            raise
        finally:
            self.active_connections -= 1
            await _close_writer(upstream_writer)
            await _close_writer(writer)


async def _serve(
    listen: str,
    port: int,
    upstream_port: int,
    keys: Mapping[str, object],
) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    gateway = Gateway(upstream_port, keys)
    server = await asyncio.start_server(
        gateway.handle,
        host=listen,
        port=port,
        limit=MAX_HEADER_BYTES * 2,
        backlog=128,
    )
    print(f"Flux Orbit ağ geçidi dinleniyor: {listen}:{port}", flush=True)
    async with server:
        await stop.wait()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Flux Orbit imzalı WS ağ geçidi")
    parser.add_argument("--listen", default="127.0.0.1", help="genel dinleme adresi")
    parser.add_argument("--port", type=int, default=8080, help="genel dinleme portu")
    parser.add_argument(
        "--upstream-port", type=int, required=True, help="loopback VMess arka uç portu"
    )
    parser.add_argument(
        "--keys-file", required=True, help="public authorized_keys.json yolu"
    )
    args = parser.parse_args(argv)

    try:
        listen = orbitlib.validate_bind(args.listen)
        if not 1 <= args.port <= 65535:
            raise ValueError("port 1-65535 arasında olmalıdır")
        if not 1 <= args.upstream_port <= 65535:
            raise ValueError("upstream-port 1-65535 arasında olmalıdır")
        if args.port == args.upstream_port:
            raise ValueError("genel port ve arka uç portu aynı olamaz")
        keys = orbit_auth.load_authorized_keys(args.keys_file)
    except ValueError as exc:
        print(f"Hata: {exc}", file=sys.stderr)
        return 2

    try:
        asyncio.run(_serve(listen, args.port, args.upstream_port, keys))
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        detail = exc.strerror or "başlatılamadı"
        print(f"Hata: ağ geçidi başlatılamadı: {detail}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
