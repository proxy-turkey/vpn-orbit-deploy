#!/usr/bin/env python3
"""Flux Orbit loopback SOCKS5 UDP ASSOCIATE koruması.

sing-box SOCKS outbound'u için yalnızca 127.0.0.1 üzerinde TCP dinler. Her TCP
denetim bağlantısına geçici bir loopback UDP aktarım portu atar; tek bir genel
IPv4 literal hedefe, her paketi doğrulayarak bağlı bir UDP soketi üzerinden
iletişim kurar. Günlük tutmaz; hedef, veri veya belirteç yazmaz.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import ipaddress
import signal
import socket
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import orbitlib  # noqa: E402

SOCKS_VERSION = 5
METHOD_NO_AUTH = 0
CMD_UDP_ASSOCIATE = 3
ATYP_IPV4 = 1
ATYP_DOMAIN = 3
ATYP_IPV6 = 4

LISTEN_HOST = "127.0.0.1"
MAX_ASSOCIATIONS = 64
NEGOTIATION_TIMEOUT = 5.0
IDLE_TIMEOUT = 60.0
MAX_PENDING_DATAGRAMS = 32

_METADATA_IPV4_NETWORKS = tuple(
    network
    for network in (ipaddress.ip_network(cidr) for cidr in orbitlib.METADATA_CIDRS)
    if network.version == 4
)
_SMTP_PORTS = frozenset(orbitlib.SMTP_PORTS)


class _HandshakeError(Exception):
    """SOCKS5 el sıkışması geçersiz veya yanıtı zaten gönderildi."""


async def _close_writer(writer: asyncio.StreamWriter | None) -> None:
    if writer is None:
        return
    with contextlib.suppress(Exception):
        writer.close()
    with contextlib.suppress(Exception, asyncio.CancelledError):
        await writer.wait_closed()


def _socks_reply(rep: int, address: str = "0.0.0.0", port: int = 0) -> bytes:
    return (
        bytes((SOCKS_VERSION, rep, 0, ATYP_IPV4))
        + socket.inet_aton(address)
        + port.to_bytes(2, "big")
    )


async def _write_bytes(writer: asyncio.StreamWriter, data: bytes) -> None:
    writer.write(data)
    await writer.drain()


async def _negotiate(
    reader: asyncio.StreamReader, writer: asyncio.StreamWriter
) -> None:
    greeting = await reader.readexactly(2)
    if greeting[0] != SOCKS_VERSION:
        raise _HandshakeError
    methods = await reader.readexactly(greeting[1])
    if METHOD_NO_AUTH not in methods:
        await _write_bytes(writer, bytes((SOCKS_VERSION, 0xFF)))
        raise _HandshakeError
    await _write_bytes(writer, bytes((SOCKS_VERSION, METHOD_NO_AUTH)))

    header = await reader.readexactly(4)
    version, command, reserved, atyp = header
    if version != SOCKS_VERSION or reserved != 0:
        await _write_bytes(writer, _socks_reply(1))
        raise _HandshakeError
    if command != CMD_UDP_ASSOCIATE:
        await _write_bytes(writer, _socks_reply(7))
        raise _HandshakeError
    if atyp == ATYP_IPV4:
        await reader.readexactly(4)
    elif atyp == ATYP_DOMAIN:
        length = (await reader.readexactly(1))[0]
        await reader.readexactly(length)
    elif atyp == ATYP_IPV6:
        await reader.readexactly(16)
    else:
        await _write_bytes(writer, _socks_reply(8))
        raise _HandshakeError
    await reader.readexactly(2)


def _parse_datagram(data: bytes) -> tuple[str, int] | None:
    """SOCKS5 UDP isteğini doğrular; yalnız tek genel IPv4 literal kabul eder."""
    if len(data) < 10:
        return None
    if data[0:2] != b"\x00\x00" or data[2] != 0 or data[3] != ATYP_IPV4:
        return None
    try:
        address = orbitlib.validate_public_ipv4(socket.inet_ntoa(data[4:8]))
    except (OSError, ValueError):
        return None
    ip = ipaddress.IPv4Address(address)
    if any(ip in network for network in _METADATA_IPV4_NETWORKS):
        return None
    port = int.from_bytes(data[8:10], "big")
    if port == 0 or port in _SMTP_PORTS:
        return None
    return address, port


def _udp_reply_header(destination: tuple[str, int]) -> bytes:
    return (
        b"\x00\x00\x00\x01"
        + socket.inet_aton(destination[0])
        + destination[1].to_bytes(2, "big")
    )


class _ClientProtocol(asyncio.DatagramProtocol):
    def __init__(self, association: _Association) -> None:
        self.association = association

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        self.association.client_datagram(data, addr)


class _ExternalProtocol(asyncio.DatagramProtocol):
    def __init__(self, association: _Association) -> None:
        self.association = association

    def datagram_received(self, data: bytes, addr: tuple) -> None:
        self.association.external_datagram(data)


class _Association:
    def __init__(
        self, guard: Guard, reader: asyncio.StreamReader
    ) -> None:
        self.guard = guard
        self.reader = reader
        self.loop = asyncio.get_running_loop()
        self.client_transport: asyncio.DatagramTransport | None = None
        self.external_transport: asyncio.DatagramTransport | None = None
        self.client_addr: tuple[str, int] | None = None
        self.destination: tuple[str, int] | None = None
        self.pending_payloads: list[bytes] = []
        self.external_opening = False
        self.external_task: asyncio.Task | None = None
        self.last_activity = self.loop.time()
        self.activity = asyncio.Event()
        self.closed = False

    def relay_port(self) -> int:
        assert self.client_transport is not None
        sockname = self.client_transport.get_extra_info("sockname")
        return int(sockname[1])

    def touch(self) -> None:
        if self.closed:
            return
        self.last_activity = self.loop.time()
        self.activity.set()

    def _pin_sender(self, addr: tuple) -> bool:
        if not isinstance(addr, tuple) or len(addr) < 2:
            return False
        if self.client_addr is None:
            if addr[0] != LISTEN_HOST:
                return False
            self.client_addr = (str(addr[0]), int(addr[1]))
            return True
        return (addr[0], addr[1]) == self.client_addr

    def client_datagram(self, data: bytes, addr: tuple) -> None:
        if self.closed:
            return
        destination = _parse_datagram(data)
        if destination is None:
            return
        if self.destination is not None and destination != self.destination:
            return
        if not self._pin_sender(addr):
            return
        self.destination = destination
        self.touch()
        payload = data[10:]
        if self.external_transport is not None:
            self._send_external(payload)
        else:
            if len(self.pending_payloads) < MAX_PENDING_DATAGRAMS:
                self.pending_payloads.append(payload)
            if not self.external_opening:
                self.external_opening = True
                self.external_task = self.loop.create_task(
                    self._open_external()
                )

    async def _open_external(self) -> None:
        assert self.destination is not None
        try:
            transport = await self.guard._open_external(
                self.destination, _ExternalProtocol(self)
            )
        except asyncio.CancelledError:
            raise
        except (OSError, ValueError):
            self.pending_payloads.clear()
            self.external_opening = False
            return
        if self.closed:
            with contextlib.suppress(Exception):
                transport.close()
            self.pending_payloads.clear()
            self.external_opening = False
            return
        self.external_transport = transport
        pending = self.pending_payloads
        self.pending_payloads = []
        for payload in pending:
            self._send_external(payload)

    def _send_external(self, payload: bytes) -> None:
        if self.closed or self.external_transport is None:
            return
        try:
            self.external_transport.sendto(payload)
        except (OSError, RuntimeError):
            pass

    def external_datagram(self, data: bytes) -> None:
        if self.closed or self.destination is None or self.client_addr is None:
            return
        if self.client_transport is None:
            return
        self.touch()
        try:
            self.client_transport.sendto(
                _udp_reply_header(self.destination) + data,
                self.client_addr,
            )
        except (OSError, RuntimeError):
            pass

    async def wait_control_eof(self) -> None:
        while await self.reader.read(1024):
            pass

    async def wait_idle(self) -> None:
        while not self.closed:
            remaining = (
                self.last_activity + self.guard.idle_timeout - self.loop.time()
            )
            if remaining <= 0:
                return
            try:
                await asyncio.wait_for(self.activity.wait(), timeout=remaining)
            except asyncio.TimeoutError:
                return
            self.activity.clear()

    async def aclose(self) -> None:
        self.closed = True
        task = self.external_task
        self.external_task = None
        if task is not None and not task.done():
            task.cancel()
        self.pending_payloads.clear()
        for transport in (self.external_transport, self.client_transport):
            if transport is not None:
                with contextlib.suppress(Exception):
                    transport.close()
        self.external_transport = None
        self.client_transport = None
        if task is not None:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task


class Guard:
    """SOCKS5 UDP ASSOCIATE isteklerini sınırlı ve tek hedefli aktarır."""

    def __init__(
        self,
        port: int,
        *,
        max_associations: int | None = None,
        negotiation_timeout: float | None = None,
        idle_timeout: float | None = None,
    ) -> None:
        if not 0 <= int(port) <= 65535:
            raise ValueError("port 0-65535 arasında olmalıdır")
        self.port = int(port)
        self.max_associations = (
            MAX_ASSOCIATIONS if max_associations is None else max_associations
        )
        self.negotiation_timeout = (
            NEGOTIATION_TIMEOUT
            if negotiation_timeout is None
            else negotiation_timeout
        )
        self.idle_timeout = IDLE_TIMEOUT if idle_timeout is None else idle_timeout
        if self.max_associations < 1:
            raise ValueError("en az bir eşzamanlı birlikte çalışma gerekir")
        if self.negotiation_timeout <= 0 or self.idle_timeout <= 0:
            raise ValueError("zaman aşımları sıfırdan büyük olmalıdır")
        self._server: asyncio.AbstractServer | None = None
        self._stopping = False
        self._starting = False
        self._active = 0
        self._associations: set[_Association] = set()
        self._tasks: set[asyncio.Task] = set()

    @property
    def active_associations(self) -> int:
        return self._active

    async def start(self) -> None:
        if self._stopping or self._starting or self._server is not None:
            raise RuntimeError(
                "UDP koruması zaten çalışıyor veya durduruldu"
            )
        self._starting = True
        server: asyncio.AbstractServer | None = None
        try:
            server = await asyncio.start_server(
                self._handle,
                host=LISTEN_HOST,
                port=self.port,
                backlog=128,
            )
            if self._stopping:
                raise RuntimeError(
                    "UDP koruması başlatma sırasında durduruldu"
                )
            self._server = server
            if server.sockets:
                self.port = int(server.sockets[0].getsockname()[1])
            server = None
        finally:
            self._starting = False
            if server is not None:
                server.close()
                await server.wait_closed()

    async def stop(self) -> None:
        self._stopping = True
        server = self._server
        self._server = None
        if server is not None:
            server.close()
        current = asyncio.current_task()
        while True:
            tasks = [task for task in self._tasks if task is not current]
            if not tasks:
                break
            for task in tasks:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
        for association in list(self._associations):
            self._associations.discard(association)
            await association.aclose()
        if server is not None:
            await server.wait_closed()

    async def _open_external(
        self,
        destination: tuple[str, int],
        protocol: asyncio.DatagramProtocol,
    ) -> asyncio.DatagramTransport:
        loop = asyncio.get_running_loop()
        transport, _ = await loop.create_datagram_endpoint(
            lambda: protocol,
            remote_addr=destination,
            family=socket.AF_INET,
        )
        return transport

    async def _handle(
        self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter
    ) -> None:
        if self._stopping:
            with contextlib.suppress(Exception):
                writer.close()
            return
        task = asyncio.current_task()
        if task is not None:
            self._tasks.add(task)
        association: _Association | None = None
        counted = False
        try:
            if self._active >= self.max_associations:
                return
            self._active += 1
            counted = True
            try:
                await asyncio.wait_for(
                    _negotiate(reader, writer),
                    timeout=self.negotiation_timeout,
                )
            except _HandshakeError:
                return
            except (
                asyncio.IncompleteReadError,
                asyncio.TimeoutError,
                ConnectionError,
                OSError,
            ):
                return

            loop = asyncio.get_running_loop()
            association = _Association(self, reader)
            try:
                transport, _ = await loop.create_datagram_endpoint(
                    lambda: _ClientProtocol(association),
                    local_addr=(LISTEN_HOST, 0),
                    family=socket.AF_INET,
                )
            except OSError:
                return
            association.client_transport = transport
            self._associations.add(association)
            try:
                await _write_bytes(
                    writer,
                    _socks_reply(0, LISTEN_HOST, association.relay_port()),
                )
            except (ConnectionError, OSError):
                return

            eof_task = loop.create_task(association.wait_control_eof())
            idle_task = loop.create_task(association.wait_idle())
            try:
                await asyncio.wait(
                    {eof_task, idle_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
            finally:
                for pending in (eof_task, idle_task):
                    if not pending.done():
                        pending.cancel()
                await asyncio.gather(
                    eof_task, idle_task, return_exceptions=True
                )
        except asyncio.CancelledError:
            raise
        finally:
            if association is not None:
                self._associations.discard(association)
                await association.aclose()
            if counted:
                self._active -= 1
            await _close_writer(writer)
            if task is not None:
                self._tasks.discard(task)


async def _serve(port: int) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    guard = Guard(port)
    await guard.start()
    try:
        await stop.wait()
    finally:
        await guard.stop()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Flux Orbit loopback SOCKS5 UDP guard"
    )
    parser.add_argument(
        "--port", type=int, required=True, help="127.0.0.1 TCP dinleme portu"
    )
    args = parser.parse_args(argv)
    if not 1 <= args.port <= 65535:
        print("Hata: port 1-65535 arasında olmalıdır", file=sys.stderr)
        return 2
    try:
        asyncio.run(_serve(args.port))
    except KeyboardInterrupt:
        return 0
    except OSError as exc:
        detail = exc.strerror or "başlatılamadı"
        print(f"Hata: UDP koruması başlatılamadı: {detail}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
