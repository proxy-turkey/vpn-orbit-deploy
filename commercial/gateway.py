"""Ticari WSS ağ geçidi: cihaz belirteci, kota, oturum iptali ve düğüm havuzu.

Bu modül yönetilen TLS sonlandırıcının arkasında çalışan, yalnızca loopback
üzerindeki güvenilir arka uçlara bağlanan bir WebSocket vekilidir. İstemci
`X-Orbit-Auth` başlığında tek bir opak cihaz belirteci gönderir; belirteç
`Store.open_session` ile arka uca bağlanmadan önce doğrulanır. `X-Orbit-Auth`
başlığı arka uca giden istek başlığından çıkarılır; diğer el sıkışma baytları
korunur. Akış yönü başına en fazla 64 KiB okunur ve okunan parça mümkünse tek
`Store.debit` çağrısıyla kalıcı olarak ücretlendirilir; 64 KiB'lik parça
debit'te pozitif bekleme veya kapasite üstü reddiyle karşılaşırsa aynı bekleyen
parça 4096 baytlık dilimlere ayrılır: her dilim önce ücretlendirilir, sonra
hemen yazılır ve ilk ücretlendirilemeyen dilimde aktarım durur; pencere 4096'ya
küçülür, ardından hemen başarılı debit'lerde ikiye katlanarak yeniden büyür.
Böylece iletilen her dilim ücretlendirilmiş olur ve eksik ücretlendirme
oluşmaz; zaman aşımına uğrayan bir debit işçi iş parçacığı daha sonra
tamamlanabilir, bu da en fazla bir 4096 baytlık dilim için muhafazakâr fazla
ücretlendirmedir. Başlık/artık baytlar ve el sıkışma yanıtı da aynı kurala
tabidir. İptal ve kota değişiklikleri debit anında doğrusallaşır; bu nedenle
bir iptalden sonra en fazla önceden ücretlendirilmiş bir parça (<= 64 KiB)
iletilmiş olabilir.

Akış boşta olsa bile oturum `Store.session_active` ile yoklanır ve iptal edilen
oturumun aktarımı durdurulur. Boşta kalan oturumun deposu kirası,
`lease_renew_interval` aralığıyla `Store.debit(session_id, 0)` kalp atışıyla
yenilenir; başarılı her veri ücretlendirmesi de kira yenilemesi sayılır.
Depo çağrıları ağ geçidinin kendi sınırlı iş parçacığı havuzunda çalışır.
`store_timeout`, depo `LOCK_TIMEOUT_SECONDS` sunuyorsa en az o değer + 2 saniye
olmalıdır; sunmuyorsa bu marjın depo sözleşmesince sağlandığı varsayılır.
`close_session` en iyi çabadır; depo `LOCK_TIMEOUT_SECONDS` sunuyorsa kapanış
için en az o süre + 1 saniye beklenir, yine de son çare kira sona ermesidir.

Gizlilik: istek gövdesi, hedef adresler, belirteçler ve oturum kimlikleri
loglanmaz. Bu modül kişisel Flux Orbit anahtarlarını veya yapılandırmasını
kullanmaz.
"""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import ipaddress
import math
import sys
import time
from collections.abc import Callable, Mapping
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Protocol

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

# Güvenilir başlık ayrıştırma yardımcıları kişisel ağ geçidinden yeniden kullanılır.
from server.gateway import BadRequest, MAX_HEADER_BYTES, _parse_head  # noqa: E402

WS_PATH = "/tunnel"
HEALTH_PATH = "/healthz"
AUTH_HEADER = "X-Orbit-Auth"
DEFAULT_MAX_TOKEN_BYTES = 512
MAX_TOKEN_BYTES = DEFAULT_MAX_TOKEN_BYTES
STREAM_CHUNK = 4096
STREAM_WINDOW_MAX = 64 * 1024

HEADER_TIMEOUT = 10.0
ALLOCATE_TIMEOUT = 5.0
CONNECT_TIMEOUT = 5.0
HEALTH_TIMEOUT = 2.0
WRITE_TIMEOUT = 10.0
STREAM_READ_TIMEOUT = 300.0
STORE_TIMEOUT = 8.0
STORE_LOCK_MARGIN = 2.0
CLEANUP_TIMEOUT = 2.0
SESSION_POLL_INTERVAL = 0.25
LEASE_RENEW_INTERVAL = 120.0
STORE_SESSION_LEASE_SECONDS = 300.0
HEALTH_PROBE_INTERVAL = 1.0
DEBIT_MAX_WAIT = 5.0
MAX_CONNECTIONS = 128

RESPONSE_UNAUTHORIZED = (
    b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n"
    b"Connection: close\r\nCache-Control: no-store\r\n\r\n"
)
RESPONSE_BAD_GATEWAY = (
    b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n"
    b"Connection: close\r\nCache-Control: no-store\r\n\r\n"
)
RESPONSE_UNAVAILABLE = (
    b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n"
    b"Connection: close\r\nCache-Control: no-store\r\n\r\n"
)

_AUTH_HEADER_LOWER = AUTH_HEADER.lower()
_AUTH_HEADER_BYTES_LOWER = _AUTH_HEADER_LOWER.encode("ascii")
_LEASE_DEFAULT = object()


class _RelayStop(Exception):
    """Aktarım güvenli biçimde durdurulmalı; bağlantılar kapatılır."""


class _GatewayClosed(Exception):
    """Ağ geçidi veya depo iş parçacığı havuzu kapandı; istek güvenli reddedilir."""


class _OpenSessionLimit(Exception):
    """Eşzamanlı açık oturum açma geri kalanı dolu; istek 503 alır."""


class _LeaseTracker:
    """Oturumun son başarılı depo yenileme anını monotonik saatle izler."""

    __slots__ = ("last_renewal",)

    def __init__(self) -> None:
        self.last_renewal = time.monotonic()

    def mark(self) -> None:
        self.last_renewal = time.monotonic()


class _FlowWindow:
    """Yön başına uyarlanabilir okuma/ücretlendirme pencere boyutu."""

    __slots__ = ("window",)

    def __init__(self) -> None:
        self.window = STREAM_WINDOW_MAX

    def shrink(self) -> None:
        self.window = STREAM_CHUNK

    def grow(self) -> None:
        self.window = min(STREAM_WINDOW_MAX, self.window * 2)


class SessionStore(Protocol):
    """Senkron oturum/kota deposu; çağrılar ağ geçidinin iş parçacığı havuzunda yapılır.

    `debit` dönüşü: `0` kalıcı olarak ücretlendirildi; pozitif sayı bekle ve
    aynı bayt için yeniden dene; `None` oturumu kapat. Çağrılar kısa süreli
    olmalı ve SQLite meşgul/işlem zaman aşımlarını çağıran katman sınırlamalıdır.
    İsteğe bağlı `bind_session_node(session_id, node_id)` yalnızca görüntüleme
    meta verisidir; yoksa yok sayılır, hataları yutulur.
    """

    def open_session(self, token: str) -> object | None: ...

    def debit(self, session_id: object, size: int) -> float | None: ...

    def session_active(self, session_id: object) -> bool: ...

    def close_session(self, session_id: object) -> None: ...


class NodeReservation(Protocol):
    """Havuzun ayırdığı loopback düğüm rezervasyonu; `release` senkrondur."""

    node_id: str
    port: int

    def release(self) -> None: ...


class NodePool(Protocol):
    """Loopback düğüm havuzu; sağlık için isteğe bağlı snapshot/probe_once."""

    async def acquire(self) -> NodeReservation | None: ...


def _require_positive_number(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise TypeError(f"{name} must be a number")
    if not math.isfinite(value) or value <= 0:
        raise ValueError(f"{name} must be positive and finite")
    return float(value)


def _store_session_lease(store: object) -> float:
    raw = getattr(store, "session_lease_seconds", STORE_SESSION_LEASE_SECONDS)
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise TypeError("store session_lease_seconds must be a number")
    lease = float(raw)
    if not math.isfinite(lease) or lease <= 0:
        raise ValueError("store session_lease_seconds must be positive and finite")
    return lease


def _require_lease_renew_interval(value: object, lease_seconds: float) -> float:
    interval = _require_positive_number(value, "lease_renew_interval")
    if interval > lease_seconds / 2.0:
        raise ValueError(
            "lease_renew_interval must not exceed half the store session lease"
        )
    return interval


def _store_lock_timeout(store: object) -> float | None:
    raw = getattr(store, "LOCK_TIMEOUT_SECONDS", None)
    if raw is None:
        return None
    if isinstance(raw, bool) or not isinstance(raw, (int, float)):
        raise TypeError("store LOCK_TIMEOUT_SECONDS must be a number")
    value = float(raw)
    if not math.isfinite(value) or value <= 0:
        raise ValueError("store LOCK_TIMEOUT_SECONDS must be positive and finite")
    return value


def _store_token_limit(store: object) -> int:
    raw = getattr(store, "MAX_TOKEN_LENGTH", DEFAULT_MAX_TOKEN_BYTES)
    if isinstance(raw, bool) or not isinstance(raw, int) or raw <= 0:
        return DEFAULT_MAX_TOKEN_BYTES
    return raw


def _validate_backend_host(value: object) -> str:
    if not isinstance(value, str):
        raise TypeError("backend_host must be a string")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("backend_host must be a loopback IP address") from exc
    if not address.is_loopback:
        raise ValueError("backend_host must be a loopback IP address")
    return str(address)


def _valid_token_shape(token: str, max_bytes: int = MAX_TOKEN_BYTES) -> bool:
    if not token or len(token) > max_bytes or not token.isascii():
        return False
    return all(0x21 <= ord(ch) <= 0x7E for ch in token)


def _strip_auth_header(head: bytes) -> bytes:
    """İstek başlığındaki `X-Orbit-Auth` satırını diğer baytları koruyarak siler."""
    if not head.endswith(b"\r\n\r\n"):
        raise BadRequest
    lines = head[:-4].split(b"\r\n")
    if not lines or not lines[0]:
        raise BadRequest
    kept = [lines[0]]
    removed = 0
    for line in lines[1:]:
        name, separator, _value = line.partition(b":")
        if not separator:
            raise BadRequest
        if name.lower() == _AUTH_HEADER_BYTES_LOWER:
            removed += 1
        else:
            kept.append(line)
    if removed != 1:
        raise BadRequest
    return b"\r\n".join(kept) + b"\r\n\r\n"


async def _read_head(
    reader: asyncio.StreamReader,
    timeout: float,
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
            chunk = await reader.read(
                min(STREAM_WINDOW_MAX, MAX_HEADER_BYTES + 1 - len(data))
            )
            if not chunk:
                raise BadRequest
            data.extend(chunk)

    return await asyncio.wait_for(_read(), timeout=timeout)


async def _close_writer(
    writer: asyncio.StreamWriter | None,
    timeout: float,
) -> None:
    if writer is None:
        return
    with contextlib.suppress(Exception, asyncio.CancelledError):
        writer.close()
    with contextlib.suppress(
        asyncio.CancelledError, asyncio.TimeoutError, Exception
    ):
        await asyncio.wait_for(writer.wait_closed(), timeout=timeout)


class Gateway:
    """Cihaz belirteçli ticari WSS vekili; `handle` asyncio sunucusuna verilir.

    `lease_renew_interval` depoların `session_lease_seconds` kirasından türetilir;
    verilmezse `min(120, kira / 3)` kullanılır ve en fazla kira / 2 olabilir.
    """

    def __init__(
        self,
        store: SessionStore,
        pool: NodePool,
        *,
        backend_host: str = "127.0.0.1",
        max_connections: int = MAX_CONNECTIONS,
        header_timeout: float = HEADER_TIMEOUT,
        allocate_timeout: float = ALLOCATE_TIMEOUT,
        connect_timeout: float = CONNECT_TIMEOUT,
        health_timeout: float = HEALTH_TIMEOUT,
        write_timeout: float = WRITE_TIMEOUT,
        read_timeout: float = STREAM_READ_TIMEOUT,
        store_timeout: float = STORE_TIMEOUT,
        cleanup_timeout: float = CLEANUP_TIMEOUT,
        poll_interval: float = SESSION_POLL_INTERVAL,
        lease_renew_interval: float | object = _LEASE_DEFAULT,
        debit_max_wait: float = DEBIT_MAX_WAIT,
        health_probe_interval: float = HEALTH_PROBE_INTERVAL,
    ) -> None:
        if isinstance(max_connections, bool) or not isinstance(max_connections, int):
            raise TypeError("max_connections must be an int")
        if max_connections <= 0:
            raise ValueError("max_connections must be positive")
        self.store = store
        self.pool = pool
        self.backend_host = _validate_backend_host(backend_host)
        self.max_connections = max_connections
        self.max_token_bytes = _store_token_limit(store)
        self.header_timeout = _require_positive_number(
            header_timeout, "header_timeout"
        )
        self.allocate_timeout = _require_positive_number(
            allocate_timeout, "allocate_timeout"
        )
        self.connect_timeout = _require_positive_number(
            connect_timeout, "connect_timeout"
        )
        self.health_timeout = _require_positive_number(
            health_timeout, "health_timeout"
        )
        self.write_timeout = _require_positive_number(write_timeout, "write_timeout")
        self.read_timeout = _require_positive_number(read_timeout, "read_timeout")
        store_timeout_value = _require_positive_number(
            store_timeout, "store_timeout"
        )
        lock_timeout = _store_lock_timeout(store)
        if (
            lock_timeout is not None
            and store_timeout_value < lock_timeout + STORE_LOCK_MARGIN
        ):
            raise ValueError(
                "store_timeout must be at least store LOCK_TIMEOUT_SECONDS + 2.0"
            )
        self.store_timeout = store_timeout_value
        self.cleanup_timeout = _require_positive_number(
            cleanup_timeout, "cleanup_timeout"
        )
        self.store_lock_timeout = lock_timeout
        self.close_session_timeout = (
            max(self.cleanup_timeout, lock_timeout + 1.0)
            if lock_timeout is not None
            else self.cleanup_timeout
        )
        self.poll_interval = _require_positive_number(poll_interval, "poll_interval")
        self.store_lease_seconds = _store_session_lease(store)
        if lease_renew_interval is _LEASE_DEFAULT:
            self.lease_renew_interval = min(
                LEASE_RENEW_INTERVAL, self.store_lease_seconds / 3.0
            )
        else:
            self.lease_renew_interval = _require_lease_renew_interval(
                lease_renew_interval, self.store_lease_seconds
            )
        self.debit_max_wait = _require_positive_number(
            debit_max_wait, "debit_max_wait"
        )
        self.health_probe_interval = _require_positive_number(
            health_probe_interval, "health_probe_interval"
        )
        self.executor_workers = min(64, max(8, max_connections // 2))
        self._executor: ThreadPoolExecutor | None = ThreadPoolExecutor(
            max_workers=self.executor_workers,
            thread_name_prefix="commercial-gateway",
        )
        self._closed = False
        self._open_semaphore: asyncio.Semaphore | None = None
        self._health_lock: asyncio.Lock | None = None
        self._last_health_probe: float | None = None
        self._last_health_ok = False
        self.active_connections = 0
        self._compensation_tasks: set[asyncio.Task[object]] = set()

    def close(self, *, wait: bool = True) -> None:
        """Depo iş parçacığı havuzunu kapatır; idempotenttir."""
        self._closed = True
        executor = self._executor
        if executor is None:
            return
        self._executor = None
        executor.shutdown(wait=wait, cancel_futures=True)

    @property
    def open_session_permits(self) -> int:
        semaphore = self._open_semaphore
        if semaphore is None:
            return self.max_connections
        return int(getattr(semaphore, "_value", 0))

    # --- Depo çağrıları -------------------------------------------------

    async def _run_store(
        self, method: Callable[..., object], *args: object
    ) -> object:
        executor = self._executor
        if executor is None or self._closed:
            raise _GatewayClosed("gateway is closed")
        loop = asyncio.get_running_loop()
        try:
            future = loop.run_in_executor(executor, method, *args)
        except RuntimeError as exc:
            raise _GatewayClosed("gateway store executor stopped") from exc
        try:
            result = await future
        except asyncio.CancelledError:
            if self._closed:
                raise _GatewayClosed(
                    "gateway store executor stopped"
                ) from None
            raise
        if self._closed:
            raise _GatewayClosed("gateway is closed")
        return result

    async def _store_call(self, method: Callable[..., object], *args: object) -> object:
        return await asyncio.wait_for(
            self._run_store(method, *args),
            timeout=self.store_timeout,
        )

    def _compensate_late_open(
        self, worker: asyncio.Future[object | None]
    ) -> None:
        def _on_done(task: asyncio.Future[object | None]) -> None:
            try:
                session_id = task.result()
            except BaseException:
                return
            if session_id is None:
                return
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                # Döngü kapandıysa depo kira/son kullanım süresi son çaredir.
                return
            compensation = loop.create_task(self._late_close_session(session_id))
            self._compensation_tasks.add(compensation)
            compensation.add_done_callback(self._compensation_tasks.discard)

        worker.add_done_callback(_on_done)

    async def _late_close_session(self, session_id: object) -> None:
        await self._close_session(session_id)

    def _abandon_open_worker(
        self,
        concurrent: object,
        worker: asyncio.Future[object | None],
    ) -> None:
        cancel = getattr(concurrent, "cancel", None)
        cancelled = False
        if callable(cancel):
            try:
                cancelled = bool(cancel())
            except Exception:
                cancelled = False
        if cancelled:
            if not worker.done():
                worker.cancel()
            return
        # Çalışan/bitmiş işçi iptal edilemez: dönen oturum gecikmeli kapatılır.
        self._compensate_late_open(worker)

    async def _open_session(self, token: str) -> object | None:
        # Açık oturum işleri max_connections ile sınırlanır; izin işçi
        # gerçekten bitince (gecikmeli kapatma dahil) bırakılır.
        semaphore = self._open_semaphore
        if semaphore is None:
            semaphore = asyncio.Semaphore(self.max_connections)
            self._open_semaphore = semaphore
        if semaphore.locked():
            raise _OpenSessionLimit("open session backlog is full")
        await semaphore.acquire()
        try:
            executor = self._executor
            if executor is None or self._closed:
                raise _GatewayClosed("gateway is closed")
            try:
                concurrent = executor.submit(self.store.open_session, token)
            except RuntimeError as exc:
                raise _GatewayClosed(
                    "gateway store executor stopped"
                ) from exc
            worker: asyncio.Future[object | None] = asyncio.wrap_future(
                concurrent, loop=asyncio.get_running_loop()
            )
        except BaseException:
            semaphore.release()
            raise
        worker.add_done_callback(lambda _task: semaphore.release())
        try:
            result = await asyncio.wait_for(
                asyncio.shield(worker),
                timeout=self.store_timeout,
            )
        except asyncio.TimeoutError:
            self._abandon_open_worker(concurrent, worker)
            raise
        except asyncio.CancelledError:
            self._abandon_open_worker(concurrent, worker)
            if self._closed:
                raise _GatewayClosed("gateway is closed") from None
            raise
        if self._closed:
            if result is not None:
                try:
                    loop = asyncio.get_running_loop()
                    compensation = loop.create_task(
                        self._late_close_session(result)
                    )
                    self._compensation_tasks.add(compensation)
                    compensation.add_done_callback(
                        self._compensation_tasks.discard
                    )
                except RuntimeError:
                    pass
            raise _GatewayClosed("gateway is closed")
        return result

    async def _close_session(self, session_id: object) -> None:
        # En iyi çaba; kilit zaman aşımından uzun bekle, yine de kira son çare.
        with contextlib.suppress(
            asyncio.CancelledError, asyncio.TimeoutError, Exception
        ):
            await asyncio.wait_for(
                self._run_store(self.store.close_session, session_id),
                timeout=self.close_session_timeout,
            )

    async def _bind_session_node(self, session_id: object, node_id: str) -> None:
        # Görüntüleme meta verisi: yoksa yok say, hata/zaman aşımını yut.
        method = getattr(self.store, "bind_session_node", None)
        if not callable(method):
            return
        try:
            await self._store_call(method, session_id, node_id)
        except asyncio.CancelledError:
            raise
        except Exception:
            return

    # --- Düğüm havuzu ---------------------------------------------------

    def _compensate_late_acquire(
        self, worker: asyncio.Future[object | None]
    ) -> None:
        def _on_done(task: asyncio.Future[object | None]) -> None:
            try:
                reservation = task.result()
            except BaseException:
                return
            self._release_reservation_now(reservation)

        worker.add_done_callback(_on_done)

    def _release_reservation_now(self, reservation: object | None) -> None:
        if reservation is None:
            return
        release = getattr(reservation, "release", None)
        if not callable(release):
            return
        try:
            result = release()
        except Exception:
            return
        if inspect.isawaitable(result):
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                if inspect.iscoroutine(result):
                    result.close()
                return
            task = loop.create_task(self._await_release(result))
            self._compensation_tasks.add(task)
            task.add_done_callback(self._compensation_tasks.discard)

    async def _await_release(self, awaitable: object) -> None:
        with contextlib.suppress(
            asyncio.CancelledError, asyncio.TimeoutError, Exception
        ):
            await asyncio.wait_for(awaitable, timeout=self.cleanup_timeout)  # type: ignore[arg-type]

    async def _acquire_reservation(self) -> object | None:
        acquire = getattr(self.pool, "acquire", None)
        if not callable(acquire):
            raise TypeError("pool.acquire must be callable")
        result = acquire()
        if not inspect.isawaitable(result):
            raise TypeError("pool.acquire must be awaitable")
        worker: asyncio.Future[object | None] = asyncio.ensure_future(result)
        try:
            return await asyncio.wait_for(
                asyncio.shield(worker),
                timeout=self.allocate_timeout,
            )
        except asyncio.TimeoutError:
            self._compensate_late_acquire(worker)
            raise
        except asyncio.CancelledError:
            self._compensate_late_acquire(worker)
            raise

    def _reservation_port(self, reservation: object) -> int | None:
        node_id = getattr(reservation, "node_id", None)
        port = getattr(reservation, "port", None)
        release = getattr(reservation, "release", None)
        if not isinstance(node_id, str) or not node_id:
            return None
        if isinstance(port, bool) or not isinstance(port, int):
            return None
        if not 1 <= port <= 65535:
            return None
        if not callable(release):
            return None
        return port

    async def _release_reservation(self, reservation: object) -> None:
        release = getattr(reservation, "release", None)
        if not callable(release):
            return
        with contextlib.suppress(
            asyncio.CancelledError, asyncio.TimeoutError, Exception
        ):
            result = release()
            if inspect.isawaitable(result):
                await asyncio.wait_for(result, timeout=self.cleanup_timeout)

    async def _mark_failed(self, node_id: str) -> None:
        mark_failed = getattr(self.pool, "mark_failed", None)
        if not callable(mark_failed):
            return
        with contextlib.suppress(
            asyncio.CancelledError, asyncio.TimeoutError, Exception
        ):
            result = mark_failed(node_id)
            if inspect.isawaitable(result):
                await asyncio.wait_for(result, timeout=self.cleanup_timeout)

    async def _refresh_health_probe(self) -> bool:
        probe = getattr(self.pool, "probe_once", None)
        if not callable(probe):
            return True
        if self._health_lock is None:
            self._health_lock = asyncio.Lock()
        try:
            await asyncio.wait_for(
                self._health_lock.acquire(), timeout=self.health_timeout
            )
        except asyncio.TimeoutError:
            return False
        try:
            now = time.monotonic()
            if (
                self._last_health_probe is not None
                and now - self._last_health_probe
                < self.health_probe_interval
            ):
                return self._last_health_ok
            self._last_health_probe = now
            self._last_health_ok = False
            try:
                if inspect.iscoroutinefunction(probe):
                    await asyncio.wait_for(
                        probe(), timeout=self.health_timeout
                    )
                else:
                    result = await asyncio.wait_for(
                        self._run_store(probe),
                        timeout=self.health_timeout,
                    )
                    if inspect.isawaitable(result):
                        await asyncio.wait_for(
                            result, timeout=self.health_timeout
                        )
            except asyncio.CancelledError:
                raise
            except Exception:
                return False
            self._last_health_ok = True
            return True
        finally:
            self._health_lock.release()

    async def _backend_serving(self) -> bool:
        if not await self._refresh_health_probe():
            return False
        snapshot = getattr(self.pool, "snapshot", None)
        if not callable(snapshot):
            return False
        try:
            statuses = snapshot()
            if statuses is None or isinstance(statuses, (str, bytes)):
                return False
            for status in statuses:
                if getattr(status, "healthy", None) is True:
                    return True
        except Exception:
            return False
        return False

    # --- HTTP/WS girişi -------------------------------------------------

    def _authorized_token(
        self,
        method: str,
        target: str,
        version: str,
        headers: Mapping[str, list[str]],
    ) -> str | None:
        if method != "GET" or target != WS_PATH or version != "HTTP/1.1":
            return None
        upgrades = headers.get("upgrade", [])
        if len(upgrades) != 1 or upgrades[0].strip().lower() != "websocket":
            return None
        connections = headers.get("connection", [])
        if not connections:
            return None
        tokens = [
            part.strip().lower()
            for value in connections
            for part in value.split(",")
        ]
        if "upgrade" not in tokens:
            return None
        auth_values = headers.get(_AUTH_HEADER_LOWER, [])
        if len(auth_values) != 1:
            return None
        token = auth_values[0]
        if not _valid_token_shape(token, self.max_token_bytes):
            return None
        return token

    async def _send_bytes(self, writer: asyncio.StreamWriter, data: bytes) -> None:
        try:
            writer.write(data)
            await asyncio.wait_for(writer.drain(), timeout=self.write_timeout)
        except (asyncio.TimeoutError, ConnectionError, OSError):
            pass

    async def _send_response(
        self,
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
        await self._send_bytes(writer, head + body)

    async def _handle_health(self, writer: asyncio.StreamWriter) -> None:
        if await self._backend_serving():
            await self._send_response(writer, "200 OK", b"ok\n")
        else:
            await self._send_response(
                writer, "503 Service Unavailable", b"unavailable\n"
            )

    # --- Akış ve ücretlendirme -----------------------------------------

    async def _write_bounded(
        self, writer: asyncio.StreamWriter, data: bytes
    ) -> None:
        if writer.is_closing():
            raise _RelayStop
        try:
            writer.write(data)
            await asyncio.wait_for(writer.drain(), timeout=self.write_timeout)
        except asyncio.TimeoutError as exc:
            raise _RelayStop from exc
        except (ConnectionError, OSError) as exc:
            raise _RelayStop from exc

    async def _debit_result(
        self,
        session_id: object,
        size: int,
        revoked: asyncio.Event,
    ) -> float | None:
        if revoked.is_set():
            raise _RelayStop
        try:
            value = await self._store_call(self.store.debit, session_id, size)
        except asyncio.CancelledError:
            raise
        except Exception as exc:
            raise _RelayStop from exc
        if revoked.is_set():
            raise _RelayStop
        if value is None:
            return None
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise _RelayStop
        if not math.isfinite(value):
            raise _RelayStop
        if value < 0:
            raise _RelayStop
        return float(value)

    async def _charge_piece(
        self,
        session_id: object,
        size: int,
        revoked: asyncio.Event,
        lease: _LeaseTracker,
    ) -> bool:
        deadline = time.monotonic() + self.debit_max_wait
        immediate = True
        while True:
            value = await self._debit_result(session_id, size, revoked)
            if value is None:
                raise _RelayStop
            if value == 0:
                lease.mark()
                return immediate
            remaining = deadline - time.monotonic()
            if remaining <= 0 or value > remaining:
                raise _RelayStop
            immediate = False
            try:
                await asyncio.wait_for(revoked.wait(), timeout=value)
            except asyncio.TimeoutError:
                continue
            raise _RelayStop

    async def _send_charged(
        self,
        session_id: object,
        writer: asyncio.StreamWriter,
        data: bytes,
        revoked: asyncio.Event,
        lease: _LeaseTracker,
        flow: _FlowWindow,
    ) -> None:
        size = len(data)
        if size == 0:
            return
        if size <= STREAM_CHUNK:
            if await self._charge_piece(
                session_id, size, revoked, lease
            ):
                flow.grow()
            if revoked.is_set():
                raise _RelayStop
            await self._write_bounded(writer, data)
            return
        value = await self._debit_result(session_id, size, revoked)
        if value == 0:
            lease.mark()
            flow.grow()
            if revoked.is_set():
                raise _RelayStop
            await self._write_bounded(writer, data)
            return
        flow.shrink()
        # Pozitif bekleme veya (burst'ü aşan istekte olduğu gibi) red: aynı
        # bekleyen parçayı 4096 baytlık dilimler halinde sırayla ücretlendir
        # ve ücretlendirilen dilimi hemen yaz; ilk başarısız dilimde dur.
        for offset in range(0, size, STREAM_CHUNK):
            if revoked.is_set():
                raise _RelayStop
            piece = data[offset : offset + STREAM_CHUNK]
            await self._charge_piece(session_id, len(piece), revoked, lease)
            if revoked.is_set():
                raise _RelayStop
            await self._write_bounded(writer, piece)

    async def _renew_lease(
        self,
        session_id: object,
        lease: _LeaseTracker,
        revoked: asyncio.Event,
    ) -> None:
        try:
            value = await self._store_call(self.store.debit, session_id, 0)
        except asyncio.CancelledError:
            raise
        except Exception:
            revoked.set()
            return
        if value is None or isinstance(value, bool):
            revoked.set()
            return
        if not isinstance(value, (int, float)):
            revoked.set()
            return
        if not math.isfinite(value) or value != 0:
            revoked.set()
            return
        lease.mark()

    async def _forward_charged(
        self,
        session_id: object,
        writer: asyncio.StreamWriter,
        data: bytes,
        revoked: asyncio.Event,
        lease: _LeaseTracker,
        flow: _FlowWindow,
    ) -> None:
        if revoked.is_set():
            raise _RelayStop
        await self._send_charged(
            session_id, writer, data, revoked, lease, flow
        )

    async def _poll_session(
        self,
        session_id: object,
        lease: _LeaseTracker,
        revoked: asyncio.Event,
    ) -> None:
        while True:
            if time.monotonic() - lease.last_renewal >= self.lease_renew_interval:
                await self._renew_lease(session_id, lease, revoked)
                if revoked.is_set():
                    return
            try:
                active = await self._store_call(
                    self.store.session_active, session_id
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                revoked.set()
                return
            if active is not True:
                revoked.set()
                return
            elapsed = time.monotonic() - lease.last_renewal
            remaining = self.lease_renew_interval - elapsed
            sleep_for = (
                self.poll_interval
                if remaining >= self.poll_interval
                else max(0.001, remaining)
            )
            await asyncio.sleep(sleep_for)

    async def _relay(
        self,
        client_reader: asyncio.StreamReader,
        client_writer: asyncio.StreamWriter,
        upstream_reader: asyncio.StreamReader,
        upstream_writer: asyncio.StreamWriter,
        session_id: object,
        revoked: asyncio.Event,
        lease: _LeaseTracker,
        to_upstream_flow: _FlowWindow,
        to_client_flow: _FlowWindow,
        poll_task: asyncio.Task[None],
    ) -> None:
        async def pump(
            reader: asyncio.StreamReader,
            writer: asyncio.StreamWriter,
            flow: _FlowWindow,
        ) -> None:
            while True:
                if revoked.is_set():
                    return
                try:
                    data = await asyncio.wait_for(
                        reader.read(flow.window),
                        timeout=self.read_timeout,
                    )
                except asyncio.TimeoutError:
                    return
                except (ConnectionError, OSError, asyncio.IncompleteReadError):
                    return
                if not data:
                    return
                await self._send_charged(
                    session_id, writer, data, revoked, lease, flow
                )

        tasks: set[asyncio.Task[None]] = {
            asyncio.create_task(
                pump(client_reader, upstream_writer, to_upstream_flow)
            ),
            asyncio.create_task(
                pump(upstream_reader, client_writer, to_client_flow)
            ),
            poll_task,
        }
        try:
            await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        finally:
            for task in tasks:
                if not task.done():
                    task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)

    async def handle(
        self,
        reader: asyncio.StreamReader,
        writer: asyncio.StreamWriter,
    ) -> None:
        if self.active_connections >= self.max_connections:
            await _close_writer(writer, self.cleanup_timeout)
            return
        self.active_connections += 1
        upstream_writer: asyncio.StreamWriter | None = None
        session_id: object | None = None
        reservation: object | None = None
        poll_task: asyncio.Task[None] | None = None
        try:
            try:
                head, leftover = await _read_head(reader, self.header_timeout)
                method, target, version, headers = _parse_head(head)
            except (BadRequest, asyncio.TimeoutError, OSError, UnicodeError):
                await self._send_bytes(writer, RESPONSE_UNAUTHORIZED)
                return

            if method == "GET" and target == HEALTH_PATH and version == "HTTP/1.1":
                await self._handle_health(writer)
                return

            token = self._authorized_token(method, target, version, headers)
            if token is None:
                await self._send_bytes(writer, RESPONSE_UNAUTHORIZED)
                return

            try:
                scrubbed_head = _strip_auth_header(head)
            except BadRequest:
                await self._send_bytes(writer, RESPONSE_UNAUTHORIZED)
                return

            try:
                session_id = await self._open_session(token)
            except (asyncio.TimeoutError, Exception):
                await self._send_bytes(writer, RESPONSE_UNAVAILABLE)
                return
            if session_id is None:
                await self._send_bytes(writer, RESPONSE_UNAUTHORIZED)
                return

            revoked = asyncio.Event()
            lease = _LeaseTracker()
            to_upstream_flow = _FlowWindow()
            to_client_flow = _FlowWindow()
            poll_task = asyncio.create_task(
                self._poll_session(session_id, lease, revoked)
            )

            try:
                reservation = await self._acquire_reservation()
            except (asyncio.TimeoutError, Exception):
                reservation = None
            if reservation is None:
                await self._send_bytes(writer, RESPONSE_UNAVAILABLE)
                return
            port = self._reservation_port(reservation)
            if port is None:
                await self._send_bytes(writer, RESPONSE_UNAVAILABLE)
                return
            await self._bind_session_node(
                session_id, getattr(reservation, "node_id")
            )
            if revoked.is_set():
                return

            try:
                upstream_reader, upstream_writer = await asyncio.wait_for(
                    asyncio.open_connection(self.backend_host, port),
                    timeout=self.connect_timeout,
                )
            except (OSError, asyncio.TimeoutError, ValueError):
                await self._mark_failed(getattr(reservation, "node_id"))
                await self._send_bytes(writer, RESPONSE_BAD_GATEWAY)
                return
            if revoked.is_set():
                return

            try:
                await self._forward_charged(
                    session_id,
                    upstream_writer,
                    scrubbed_head,
                    revoked,
                    lease,
                    to_upstream_flow,
                )
                if leftover:
                    await self._forward_charged(
                        session_id,
                        upstream_writer,
                        leftover,
                        revoked,
                        lease,
                        to_upstream_flow,
                    )
                if revoked.is_set():
                    return
                await self._relay(
                    reader,
                    writer,
                    upstream_reader,
                    upstream_writer,
                    session_id,
                    revoked,
                    lease,
                    to_upstream_flow,
                    to_client_flow,
                    poll_task,
                )
            except asyncio.CancelledError:
                raise
            except Exception:
                return
        except asyncio.CancelledError:
            raise
        finally:
            if poll_task is not None:
                poll_task.cancel()
                with contextlib.suppress(
                    asyncio.CancelledError, asyncio.TimeoutError, Exception
                ):
                    await asyncio.wait_for(
                        poll_task, timeout=self.cleanup_timeout
                    )
            await _close_writer(upstream_writer, self.cleanup_timeout)
            await _close_writer(writer, self.cleanup_timeout)
            if session_id is not None:
                await self._close_session(session_id)
            if reservation is not None:
                await self._release_reservation(reservation)
            self.active_connections -= 1
