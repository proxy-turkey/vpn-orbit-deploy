"""Cihaz kapsamlı kontrol düzlemi için senkron oturum/kota deposu uyarlayıcısı.

`DeviceStore`, `commercial.gateway.SessionStore` sözleşmesini değiştirmeden
uygular ve doğrudan `Gateway(store=...)` ile enjekte edilebilir. Yerel prototip
otoriteye (`commercial/control/device-prototype`) iki JSON POST ucuyla bağlanır:

* ``POST /v1/device/lease`` ``{generation}`` ->
  ``{account, revision, ttl, period, rate, max_sessions}``; ``ttl == 0`` yetki
  yok demektir.
* ``POST /v1/device/reserve``
  ``{generation, revision, period, items: [{id, want}]}`` ->
  ``{grants: {id: bytes}}``; eksik veya ``0`` grant reddedilir. ``revision`` ve
  ``period`` zarf alanları katı sözleşmedir ve her istekte gönderilir; otorite
  bunları güncel hesap revizyonu/dönemiyle eşleştiremezse grant vermez.

Güvenlik ve muhasebe sözleşmeleri:

* Cihaz bearer'ı genel bir yapılandırma sırrı değildir. Yalnız
  ``open_session`` çağrısıyla gelir, yalnız o cihazın açık oturumu varken
  bellekte tutulur ve son oturum kapanınca bırakılır. Bellek içi cihaz
  anahtarı ham belirtecin SHA-256 özetidir; ham belirteç hiçbir yere yazılmaz,
  hata mesajına/loga çıkmaz.
* Kira ve yetki süreleri, gerçek HTTP isteği başlamadan alınan monotonik
  zamanla çapalanır; yanıt gecikmesi veya büyük ``ttl`` değeri süreyi uzatamaz.
  Kira en fazla 60 saniyedir ve UTC ayının bitişini aşamaz.
* ``account``, ``revision``, ``period``, ``rate`` ve ``max_sessions`` otorite
  yanıtından gelir; istemci bunları uyduramaz. Oran kovası, ön ödemeli kredi ve
  oturum tavanı hesap başına tek ve paylaşımlıdır; aynı hesabın tüm cihazları
  bunları paylaşır.
* Revizyon artarsa hesabın oturumları kapatılır ve kredisi silinir; dönem
  değişince de oturumlar ve kredi geçersizleşir. Eski/düşük revizyonlu veya
  eski dönemli yanıtlar daha yeni durumu ezemez.
* Kota rezervasyonu hesap başına tek uçuştadır; rezervasyon kimliği aynı
  yaşam dönemi/dönem/revizyon için yeniden denemelerde korunur ve başarılı
  yanıt en fazla bir kez uygulanır.
* Arka plan işçisi yalnız açık oturum varken kira yeniler; oturum yokken ağ
  çağrısı yapmaz. Açılış yetkilendirmeleri sınırlı bir bütçe ve bekleyen iş
  kotasıyla, eşzamanlı istekler tek uçuşta birleştirilerek sınırlanır.
* Otoritenin tam reddi (``ttl == 0`` + geçerli ``period``) ve HTTP 401, ağ
  hatasından ayrı ele alınır: reddedilen cihazın oturumları ve bearer'ı hemen
  çitlenir, yeni giriş kabul edilmez. Hesap yalnız red yanıtı daha yeni bir
  ``account``/``revision`` bildirirse bütünüyle geçersizleşir; aksi halde aynı
  hesabın diğer cihazları etkilenmez.
"""

from __future__ import annotations

import collections
import hashlib
import http.client
import json
import math
import ssl
import threading
import time
import uuid
from collections.abc import Callable
from typing import Protocol
from urllib.parse import urlsplit

from commercial.cloud_store import (
    AUTH_REFRESH_INTERVAL,
    AUTH_RETRY_BACKOFF,
    DEFAULT_ACCOUNT_RETENTION_SECONDS,
    DEFAULT_MAX_CACHED_ACCOUNTS,
    DEFAULT_MAX_CACHED_DEVICES,
    DEFAULT_REQUEST_TIMEOUT,
    DEFAULT_RESERVE_ATTEMPTS,
    LEASE_RETRY_BACKOFF,
    MAX_ACCOUNT_RESERVE_BYTES,
    MAX_ACCOUNT_RETENTION_SECONDS,
    MAX_LEASE_TTL_SECONDS,
    MAX_REQUEST_BYTES,
    MAX_RESPONSE_BYTES,
    MAX_TOKEN_LENGTH,
    MIN_BURST_BYTES,
    OPEN_AUTHORIZE_BURST,
    OPEN_AUTHORIZE_REFILL_RATE,
    RESERVE_BLOCK_BYTES,
    RESERVE_UNKNOWN_COOLDOWN,
    WORKER_MAX_INTERVAL,
    CloudConfigurationError,
    CloudProtocolError,
    CloudStore,
    CloudStoreError,
    CloudTransportError,
    _reject_json_constant,
    _require_int,
    _require_non_negative_number,
    _require_positive_number,
    _validate_base_url,
    _validate_identifier,
    _validate_max_sessions,
    _validate_period,
    _validate_rate,
    _validate_response_id,
    _validate_revision,
    _validate_ttl,
)

DEVICE_LEASE_PATH = "/v1/device/lease"
DEVICE_RESERVE_PATH = "/v1/device/reserve"
MAX_AUTHORIZE_BACKLOG_DEFAULT = 32
DEFAULT_SESSION_LEASE_SECONDS = MAX_LEASE_TTL_SECONDS
DEFAULT_AUTH_FAILURE_BACKOFF = 1.0

_APPLIED_RESERVE_HISTORY = 16
_MAX_SESSION_ID = 2**63 - 1
_MAX_DEBIT_ROUNDS = 6


class DeviceUnauthorizedError(CloudTransportError):
    """Taşıma HTTP 401 döndürdü: cihaz bearer'ı reddedildi.

    Ağ/zaman aşımı hatalarından ayrıdır; depo bu durumda cihazı hemen çitler.
    """


class DeviceTransport(Protocol):
    """Test edilebilir JSON POST taşıması; bearer her istekte ayrı verilir."""

    def post(
        self,
        path: str,
        payload: dict[str, object],
        *,
        token: str,
        timeout: float,
    ) -> object: ...


class _HttpsDeviceTransport:
    """Sertifika doğrulamalı HTTPS taşıması; bearer yalnız istek boyunca yaşar.

    `cloud_store` taşıması HTTP durum kodunu dışa aktarmadığı için bu küçük
    uyarlama aynı sınırları korur ama 401'i `DeviceUnauthorizedError` olarak
    ayırır; diğer sonuçlar `CloudTransportError`/`CloudProtocolError` kalır.
    """

    __slots__ = ("_base_path", "_host", "_port", "_max_response")

    def __init__(self, base_url: str) -> None:
        parts = urlsplit(base_url)
        self._base_path = parts.path.rstrip("/")
        self._host = parts.hostname or ""
        self._port = parts.port or 443
        self._max_response = MAX_RESPONSE_BYTES

    def post(
        self,
        path: str,
        payload: dict[str, object],
        *,
        token: str,
        timeout: float,
    ) -> object:
        if not path.startswith("/") or len(path) > 128:
            raise CloudProtocolError("invalid request path")
        try:
            body = json.dumps(
                payload,
                separators=(",", ":"),
                ensure_ascii=True,
                allow_nan=False,
            ).encode("ascii")
        except (TypeError, ValueError):
            raise CloudProtocolError("request could not be encoded") from None
        if len(body) > MAX_REQUEST_BYTES:
            raise CloudProtocolError("request is too large")
        target = self._base_path + path
        headers = {
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
            "Accept": "application/json",
            "Content-Length": str(len(body)),
            "Connection": "close",
        }
        connection: http.client.HTTPSConnection | None = None
        try:
            connection = http.client.HTTPSConnection(
                self._host,
                self._port,
                timeout=timeout,
                context=ssl.create_default_context(),
            )
            connection.request("POST", target, body=body, headers=headers)
            response = connection.getresponse()
            if response.status == 401:
                raise DeviceUnauthorizedError("device bearer was rejected")
            if response.status != 200:
                raise CloudTransportError("cloud service returned non-200 status")
            data = response.read(self._max_response + 1)
            if len(data) > self._max_response:
                raise CloudTransportError("cloud response is too large")
        except CloudStoreError:
            raise
        except Exception:
            raise CloudTransportError("cloud HTTPS request failed") from None
        finally:
            if connection is not None:
                try:
                    connection.close()
                except Exception:
                    pass
        try:
            text = data.decode("utf-8")
            value = json.loads(text, parse_constant=_reject_json_constant)
        except CloudProtocolError:
            raise
        except (UnicodeDecodeError, ValueError, RecursionError):
            raise CloudProtocolError("cloud response is not valid JSON") from None
        return value


class _ParsedLease:
    __slots__ = ("account", "revision", "ttl", "period", "rate", "max_sessions")

    def __init__(
        self,
        account: str,
        revision: int,
        ttl: float,
        period: str,
        rate: float,
        max_sessions: int,
    ) -> None:
        self.account = account
        self.revision = revision
        self.ttl = ttl
        self.period = period
        self.rate = rate
        self.max_sessions = max_sessions


class _Device:
    """Bir cihaz özeti için yetki penceresi ve kısa ömürlü bearer."""

    __slots__ = (
        "digest",
        "present",
        "account",
        "revision",
        "rate",
        "max_sessions",
        "period",
        "deadline",
        "next_refresh",
        "seen_revision",
        "seq",
        "last_used",
        "bearer",
    )

    def __init__(self, digest: str, *, seq: int = 0) -> None:
        self.digest = digest
        self.present = False
        self.account: str | None = None
        self.revision = 0
        self.rate = 0.0
        self.max_sessions = 0
        self.period = ""
        self.deadline = 0.0
        self.next_refresh = float("-inf")
        self.seen_revision = 0
        self.seq = seq
        self.last_used = 0.0
        self.bearer: str | None = None


class _AccountState:
    """Paylaşımlı hesap durumu: oran kovası, kredi ve oturumlar."""

    __slots__ = (
        "account",
        "revision",
        "period",
        "rate",
        "capacity",
        "tokens",
        "bucket_updated_at",
        "credit",
        "sessions",
        "last_activity",
        "reserve_inflight",
        "pending_reserve",
        "applied_ids",
        "max_sessions",
    )

    def __init__(
        self,
        account: str,
        revision: int,
        period: str,
        rate: float,
        max_sessions: int,
        now: float,
    ) -> None:
        self.account = account
        self.revision = revision
        self.period = period
        self.rate = rate
        self.capacity = max(rate, float(MIN_BURST_BYTES))
        self.tokens = self.capacity
        self.bucket_updated_at = now
        self.credit = 0
        self.sessions: set[int] = set()
        self.last_activity = now
        self.reserve_inflight: _ReserveFlight | None = None
        self.pending_reserve: _PendingReserve | None = None
        self.applied_ids: collections.OrderedDict[str, None] = collections.OrderedDict()
        self.max_sessions = max_sessions


class _Session:
    __slots__ = (
        "id",
        "digest",
        "account",
        "revision",
        "period",
        "deadline",
        "closed",
    )

    def __init__(
        self,
        session_id: int,
        digest: str,
        account: str,
        revision: int,
        period: str,
        deadline: float,
    ) -> None:
        self.id = session_id
        self.digest = digest
        self.account = account
        self.revision = revision
        self.period = period
        self.deadline = deadline
        self.closed = False


class _LeaseFlight:
    __slots__ = (
        "seq",
        "digest",
        "entry",
        "event",
        "ok",
        "open_counted",
        "request_started",
        "request_wall",
        "request_period",
    )

    def __init__(self, seq: int, entry: _Device, event: threading.Event) -> None:
        self.seq = seq
        self.digest = entry.digest
        self.entry = entry
        self.event = event
        self.ok = False
        self.open_counted = True
        self.request_started = 0.0
        self.request_wall = 0.0
        self.request_period = ""


class _PendingReserve:
    __slots__ = (
        "id",
        "account",
        "revision",
        "period",
        "want",
        "next_retry_at",
    )

    def __init__(
        self,
        reserve_id: str,
        account: str,
        revision: int,
        period: str,
        want: int,
        next_retry_at: float,
    ) -> None:
        self.id = reserve_id
        self.account = account
        self.revision = revision
        self.period = period
        self.want = want
        self.next_retry_at = next_retry_at


class _ReserveFlight:
    __slots__ = (
        "id",
        "account",
        "revision",
        "period",
        "want",
        "bearer",
        "digest",
        "event",
        "success",
    )

    def __init__(
        self,
        reserve_id: str,
        account: str,
        revision: int,
        period: str,
        want: int,
        bearer: str,
        digest: str,
    ) -> None:
        self.id = reserve_id
        self.account = account
        self.revision = revision
        self.period = period
        self.want = want
        self.bearer = bearer
        self.digest = digest
        self.event = threading.Event()
        self.success = False


class DeviceStore:
    """`SessionStore` uyumlu, cihaz kapsamlı senkron kontrol düzlemi istemcisi."""

    MAX_TOKEN_LENGTH = MAX_TOKEN_LENGTH

    def __init__(
        self,
        base_url: str,
        generation: str,
        *,
        transport: DeviceTransport | None = None,
        wall_clock: Callable[[], float] | None = None,
        monotonic: Callable[[], float] | None = None,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        reserve_attempts: int = DEFAULT_RESERVE_ATTEMPTS,
        reserve_block_bytes: int = RESERVE_BLOCK_BYTES,
        max_account_reserve_bytes: int = MAX_ACCOUNT_RESERVE_BYTES,
        session_lease_seconds: float = DEFAULT_SESSION_LEASE_SECONDS,
        auth_refresh_interval: float = AUTH_REFRESH_INTERVAL,
        max_authorize_backlog: int = MAX_AUTHORIZE_BACKLOG_DEFAULT,
        auth_failure_backoff: float = DEFAULT_AUTH_FAILURE_BACKOFF,
        account_retention_seconds: float = DEFAULT_ACCOUNT_RETENTION_SECONDS,
        max_cached_devices: int = DEFAULT_MAX_CACHED_DEVICES,
        max_cached_accounts: int = DEFAULT_MAX_CACHED_ACCOUNTS,
        start_worker: bool = True,
    ) -> None:
        validated_url = _validate_base_url(base_url)
        validated_generation = _validate_identifier(generation, "generation")
        if wall_clock is not None and not callable(wall_clock):
            raise CloudConfigurationError("wall_clock must be callable")
        if monotonic is not None and not callable(monotonic):
            raise CloudConfigurationError("monotonic must be callable")
        if transport is not None and not callable(getattr(transport, "post", None)):
            raise CloudConfigurationError("transport must provide post()")
        timeout = _require_positive_number(request_timeout, "request_timeout")
        if timeout > 30.0:
            raise CloudConfigurationError("request_timeout is too large")
        attempts = _require_int(
            reserve_attempts,
            "reserve_attempts",
            minimum=1,
            maximum=5,
        )
        max_reserve = _require_int(
            max_account_reserve_bytes,
            "max_account_reserve_bytes",
            minimum=MIN_BURST_BYTES,
            maximum=MAX_ACCOUNT_RESERVE_BYTES,
        )
        block = _require_int(
            reserve_block_bytes,
            "reserve_block_bytes",
            minimum=MIN_BURST_BYTES,
            maximum=MAX_ACCOUNT_RESERVE_BYTES,
        )
        if block > max_reserve:
            raise CloudConfigurationError(
                "reserve_block_bytes must not exceed max_account_reserve_bytes"
            )
        lease_seconds = _require_positive_number(
            session_lease_seconds,
            "session_lease_seconds",
        )
        if lease_seconds > MAX_LEASE_TTL_SECONDS:
            raise CloudConfigurationError(
                "session_lease_seconds must not exceed 60 seconds"
            )
        refresh_interval = _require_positive_number(
            auth_refresh_interval,
            "auth_refresh_interval",
        )
        if refresh_interval > 30.0:
            raise CloudConfigurationError(
                "auth_refresh_interval must not exceed 30 seconds"
            )
        backlog = _require_int(
            max_authorize_backlog,
            "max_authorize_backlog",
            minimum=1,
            maximum=1024,
        )
        failure_backoff = _require_non_negative_number(
            auth_failure_backoff,
            "auth_failure_backoff",
        )
        if failure_backoff > 60.0:
            raise CloudConfigurationError("auth_failure_backoff is too large")
        retention = _require_non_negative_number(
            account_retention_seconds,
            "account_retention_seconds",
        )
        if retention > MAX_ACCOUNT_RETENTION_SECONDS:
            raise CloudConfigurationError("account_retention_seconds is too large")
        cached_devices = _require_int(
            max_cached_devices,
            "max_cached_devices",
            minimum=1,
            maximum=100_000,
        )
        cached_accounts = _require_int(
            max_cached_accounts,
            "max_cached_accounts",
            minimum=1,
            maximum=100_000,
        )
        if not isinstance(start_worker, bool):
            raise CloudConfigurationError("start_worker must be a boolean")

        self.base_url = validated_url
        self._generation = validated_generation
        self._wall_clock = wall_clock or time.time
        self._monotonic = monotonic or time.monotonic
        self._request_timeout = timeout
        self._reserve_attempts = attempts
        self._reserve_block_bytes = block
        self._max_account_reserve_bytes = max_reserve
        self._session_lease_seconds = lease_seconds
        self._auth_refresh_interval = refresh_interval
        self._max_authorize_backlog = backlog
        self._auth_failure_backoff = failure_backoff
        self._account_retention_seconds = retention
        self._max_cached_devices = cached_devices
        self._max_cached_accounts = cached_accounts
        self._transport: DeviceTransport = transport or _HttpsDeviceTransport(
            validated_url
        )

        self.session_lease_seconds = lease_seconds
        self._reserve_wait_timeout = timeout * attempts + 1.0
        self._auth_wait_timeout = timeout * attempts + 1.0

        self._lock = threading.RLock()
        self._closed = False
        self._devices: dict[str, _Device] = {}
        self._accounts: dict[str, _AccountState] = {}
        self._sessions: dict[int, _Session] = {}
        self._next_session_id = 1
        self._lease_inflight: dict[str, _LeaseFlight] = {}
        self._open_auth_inflight = 0
        self._open_auth_tokens = float(OPEN_AUTHORIZE_BURST)
        self._open_auth_budget_updated: float | None = None
        self._auth_seq = 0
        self._stop_event = threading.Event()
        self._wake = threading.Event()
        self._worker: threading.Thread | None = None
        if start_worker:
            self.start()

    def __enter__(self) -> DeviceStore:
        return self

    def __exit__(self, *_exc: object) -> None:
        self.close()

    # --- İşçi ve yaşam döngüsü -----------------------------------------

    def start(self) -> None:
        with self._lock:
            if self._closed:
                return
            if self._worker is not None and self._worker.is_alive():
                return
            self._stop_event.clear()
            worker = threading.Thread(
                target=self._worker_loop,
                name="commercial-device-store",
                daemon=True,
            )
            self._worker = worker
            worker.start()

    def close(self, *, wait: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            for session in self._sessions.values():
                session.closed = True
            self._sessions.clear()
            for account in self._accounts.values():
                account.sessions.clear()
                account.credit = 0
                account.pending_reserve = None
                self._detach_reserve_flight_locked(account)
            for entry in self._devices.values():
                entry.present = False
                entry.bearer = None
            self._devices.clear()
            self._accounts.clear()
            for flight in set(self._lease_inflight.values()):
                flight.ok = False
                self._release_open_slot_locked(flight)
                flight.event.set()
            self._lease_inflight.clear()
            worker = self._worker
            self._worker = None
        self._stop_event.set()
        self._wake.set()
        if wait and worker is not None and worker is not threading.current_thread():
            worker.join(timeout=self._request_timeout + 1.0)

    def _worker_loop(self) -> None:
        while not self._stop_event.is_set():
            try:
                self.maintenance_once()
            except Exception:
                pass
            delay = self._next_wait_delay()
            if delay is None:
                return
            self._wake.wait(delay)
            self._wake.clear()

    def _next_wait_delay(self) -> float | None:
        with self._lock:
            if self._closed:
                return None
            try:
                now = self._mono_now()
            except CloudStoreError:
                return 1.0
            candidates = [WORKER_MAX_INTERVAL]
            for digest in self._active_digests_locked():
                entry = self._devices.get(digest)
                if entry is not None and entry.bearer is not None:
                    candidates.append(entry.next_refresh - now)
            delay = min(candidates)
            if not math.isfinite(delay):
                return 0.05
            return min(WORKER_MAX_INTERVAL, max(0.05, delay))

    # --- Saat ve dönem yardımcıları ------------------------------------

    def _mono_now(self) -> float:
        try:
            raw = self._monotonic()
        except Exception:
            raise CloudStoreError("monotonic clock unavailable") from None
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise CloudStoreError("monotonic clock returned invalid value")
        try:
            value = float(raw)
        except (OverflowError, ValueError):
            raise CloudStoreError("monotonic clock returned invalid value") from None
        if not math.isfinite(value):
            raise CloudStoreError("monotonic clock returned invalid value")
        return value

    def _wall_now(self) -> float:
        try:
            raw = self._wall_clock()
        except Exception:
            raise CloudStoreError("wall clock unavailable") from None
        if isinstance(raw, bool) or not isinstance(raw, (int, float)):
            raise CloudStoreError("wall clock returned invalid value")
        try:
            value = float(raw)
        except (OverflowError, ValueError):
            raise CloudStoreError("wall clock returned invalid value") from None
        if not math.isfinite(value):
            raise CloudStoreError("wall clock returned invalid value")
        return value

    @staticmethod
    def _period_of(wall: float) -> str:
        return CloudStore._period_of(wall)

    @staticmethod
    def _period_end(period: str, wall: float) -> float:
        return CloudStore._period_end(period, wall)

    # --- Belirteç ve özet ----------------------------------------------

    @staticmethod
    def _digest_token(token: object) -> str | None:
        if not isinstance(token, str) or not token:
            return None
        if len(token) > MAX_TOKEN_LENGTH:
            return None
        if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in token):
            return None
        try:
            encoded = token.encode("ascii")
        except UnicodeEncodeError:
            return None
        return hashlib.sha256(encoded).hexdigest()

    # --- Yetki penceresi ----------------------------------------------

    def _entry_fresh_locked(
        self,
        entry: _Device,
        now: float,
        current_period: str,
    ) -> bool:
        if not entry.present or entry.deadline <= now:
            return False
        if entry.period != current_period or entry.account is None:
            return False
        account = self._accounts.get(entry.account)
        if account is None:
            return False
        if account.period != current_period or account.revision != entry.revision:
            return False
        return True

    def _enforce_current_period_locked(self, current_period: str) -> None:
        for account in list(self._accounts.values()):
            if account.period != current_period:
                self._invalidate_account_locked(account)

    # --- Hesap, kova, oturum yardımcıları ------------------------------

    def _refill_bucket_locked(self, account: _AccountState, now: float) -> None:
        if now > account.bucket_updated_at:
            elapsed = now - account.bucket_updated_at
            account.tokens = min(
                account.capacity,
                account.tokens + elapsed * account.rate,
            )
            account.bucket_updated_at = now

    def _update_account_limits_locked(
        self,
        account: _AccountState,
        rate: float,
        max_sessions: int,
        now: float,
    ) -> None:
        self._refill_bucket_locked(account, now)
        new_capacity = max(rate, float(MIN_BURST_BYTES))
        old_capacity = account.capacity
        if new_capacity > old_capacity:
            account.tokens = min(
                new_capacity,
                account.tokens + (new_capacity - old_capacity),
            )
        else:
            account.tokens = min(new_capacity, account.tokens)
        account.rate = rate
        account.capacity = new_capacity
        account.max_sessions = max_sessions

    def _account_for_lease_locked(
        self,
        parsed: _ParsedLease,
        now: float,
    ) -> _AccountState | None:
        account = self._accounts.get(parsed.account)
        if account is None:
            self._make_room_for_account_locked(protect=parsed.account, now=now)
            account = _AccountState(
                parsed.account,
                parsed.revision,
                parsed.period,
                parsed.rate,
                parsed.max_sessions,
                now,
            )
            self._accounts[parsed.account] = account
            return account
        account.last_activity = now
        if parsed.period < account.period:
            return None
        if parsed.period > account.period:
            self._invalidate_account_locked(account)
            account.period = parsed.period
            account.revision = parsed.revision
            self._update_account_limits_locked(
                account,
                parsed.rate,
                parsed.max_sessions,
                now,
            )
            return account
        if parsed.revision < account.revision:
            return None
        if parsed.revision > account.revision:
            self._invalidate_account_locked(account)
            account.revision = parsed.revision
            self._update_account_limits_locked(
                account,
                parsed.rate,
                parsed.max_sessions,
                now,
            )
            return account
        self._update_account_limits_locked(
            account,
            parsed.rate,
            parsed.max_sessions,
            now,
        )
        return account

    def _invalidate_account_locked(self, account: _AccountState) -> None:
        for session_id in list(account.sessions):
            self._close_session_locked(session_id)
        account.sessions.clear()
        account.credit = 0
        account.pending_reserve = None
        self._detach_reserve_flight_locked(account)

    def _close_session_locked(self, session_id: int) -> None:
        session = self._sessions.pop(session_id, None)
        if session is None:
            return
        session.closed = True
        account = self._accounts.get(session.account)
        if account is not None:
            account.sessions.discard(session_id)
        entry = self._devices.get(session.digest)
        if entry is not None and not self._digest_has_session_locked(
            session.digest
        ):
            entry.bearer = None

    def _digest_has_session_locked(self, digest: str) -> bool:
        for session in self._sessions.values():
            if not session.closed and session.digest == digest:
                return True
        return False

    def _close_sessions_for_digest_locked(self, digest: str) -> None:
        for session_id, session in list(self._sessions.items()):
            if session.digest == digest:
                self._close_session_locked(session_id)

    def _session_valid_locked(
        self,
        session: _Session,
        now: float,
        current_period: str,
    ) -> bool:
        if session.closed or now >= session.deadline:
            return False
        if session.period != current_period:
            return False
        entry = self._devices.get(session.digest)
        if (
            entry is None
            or not entry.present
            or entry.deadline <= now
            or entry.period != current_period
            or entry.account != session.account
            or entry.revision != session.revision
        ):
            return False
        account = self._accounts.get(session.account)
        if account is None:
            return False
        if account.period != current_period:
            self._invalidate_account_locked(account)
            return False
        if account.period != session.period or account.revision != session.revision:
            return False
        return True

    def _prune_expired_sessions_locked(
        self,
        account: _AccountState,
        now: float,
        current_period: str,
    ) -> None:
        for session_id in list(account.sessions):
            session = self._sessions.get(session_id)
            if session is None or not self._session_valid_locked(
                session,
                now,
                current_period,
            ):
                self._close_session_locked(session_id)

    def _close_expired_sessions_locked(
        self,
        now: float,
        current_period: str,
    ) -> None:
        for session in list(self._sessions.values()):
            if not self._session_valid_locked(session, now, current_period):
                self._close_session_locked(session.id)

    def _active_digests_locked(self) -> set[str]:
        digests: set[str] = set()
        for session in self._sessions.values():
            if not session.closed:
                digests.add(session.digest)
        return digests

    def _new_session_locked(
        self,
        entry: _Device,
        account: _AccountState,
        token: str,
        now: float,
    ) -> int | None:
        session_id = self._next_session_id
        if session_id > _MAX_SESSION_ID:
            return None
        self._next_session_id += 1
        session = _Session(
            session_id,
            entry.digest,
            account.account,
            account.revision,
            account.period,
            now + self._session_lease_seconds,
        )
        self._sessions[session_id] = session
        account.sessions.add(session_id)
        account.last_activity = now
        entry.bearer = token
        self._wake.set()
        return session_id

    # --- Açılış bütçesi ------------------------------------------------

    def _claim_open_budget_locked(self, now: float) -> bool:
        if self._open_auth_budget_updated is None:
            self._open_auth_budget_updated = now
        elif now > self._open_auth_budget_updated:
            elapsed = now - self._open_auth_budget_updated
            self._open_auth_tokens = min(
                float(OPEN_AUTHORIZE_BURST),
                self._open_auth_tokens + elapsed * OPEN_AUTHORIZE_REFILL_RATE,
            )
            self._open_auth_budget_updated = now
        if self._open_auth_tokens < 1.0:
            return False
        self._open_auth_tokens -= 1.0
        return True

    def _release_open_slot_locked(self, flight: _LeaseFlight) -> None:
        if flight.open_counted:
            flight.open_counted = False
            self._open_auth_inflight = max(0, self._open_auth_inflight - 1)

    # --- Lease uçuşu ---------------------------------------------------

    def _lease_for_digest(
        self,
        digest: str,
        token: str,
        *,
        force: bool = False,
    ) -> bool:
        while True:
            with self._lock:
                if self._closed:
                    return False
                try:
                    now = self._mono_now()
                    current_period = self._period_of(self._wall_now())
                except CloudStoreError:
                    return False
                entry = self._devices.get(digest)
                if (
                    not force
                    and entry is not None
                    and self._entry_fresh_locked(
                        entry,
                        now,
                        current_period,
                    )
                ):
                    return True
                if (
                    not force
                    and entry is not None
                    and not entry.present
                    and entry.next_refresh > now
                ):
                    return False
                flight = self._lease_inflight.get(digest)
                if flight is None:
                    if self._open_auth_inflight >= self._max_authorize_backlog:
                        return False
                    if not self._claim_open_budget_locked(now):
                        return False
                    self._auth_seq += 1
                    if entry is None:
                        self._make_room_for_device_locked(digest)
                        entry = _Device(digest)
                        self._devices[digest] = entry
                    flight = _LeaseFlight(
                        self._auth_seq,
                        entry,
                        threading.Event(),
                    )
                    self._lease_inflight[digest] = flight
                    self._open_auth_inflight += 1
                    break
            if not flight.event.wait(timeout=self._auth_wait_timeout):
                return False
            with self._lock:
                return flight.ok

        started = 0.0
        wall = 0.0
        period = ""
        failed = False
        try:
            started = self._mono_now()
            wall = self._wall_now()
            period = self._period_of(wall)
        except CloudStoreError:
            failed = True
        if not failed:
            with self._lock:
                flight.request_started = started
                flight.request_wall = wall
                flight.request_period = period
        response: object | None = None
        unauthorized = False
        if not failed:
            try:
                response = self._transport.post(
                    DEVICE_LEASE_PATH,
                    {"generation": self._generation},
                    token=token,
                    timeout=self._request_timeout,
                )
            except DeviceUnauthorizedError:
                unauthorized = True
            except Exception:
                failed = True
        ok = False
        with self._lock:
            try:
                if unauthorized:
                    self._fence_unauthorized_locked(flight)
                elif not failed:
                    ok = self._apply_lease_locked(response, flight)
                if not ok and not unauthorized and not self._closed:
                    self._lease_failure_locked(flight)
            finally:
                identity = self._lease_inflight.get(digest) is flight
                if identity:
                    self._lease_inflight.pop(digest, None)
                self._release_open_slot_locked(flight)
                flight.ok = ok and identity and not self._closed
                flight.event.set()
        return ok

    def _fence_unauthorized_locked(self, flight: _LeaseFlight) -> None:
        try:
            now = self._mono_now()
        except CloudStoreError:
            return
        entry = self._devices.get(flight.digest)
        if entry is not flight.entry or entry.seq > flight.seq:
            return
        self._fence_device_locked(entry, entry.period, now)

    @staticmethod
    def _parse_lease_response(response: object) -> _ParsedLease | None:
        if not isinstance(response, dict):
            return None
        try:
            raw_account = response["account"]
            raw_revision = response["revision"]
            raw_ttl = response["ttl"]
            raw_period = response["period"]
            raw_rate = response["rate"]
            raw_sessions = response["max_sessions"]
        except KeyError:
            return None
        account = _validate_response_id(raw_account)
        revision = _validate_revision(raw_revision)
        ttl = _validate_ttl(raw_ttl, MAX_LEASE_TTL_SECONDS)
        period = _validate_period(raw_period)
        rate = _validate_rate(raw_rate)
        max_sessions = _validate_max_sessions(raw_sessions)
        if (
            account is None
            or revision is None
            or ttl is None
            or period is None
            or rate is None
            or max_sessions is None
        ):
            return None
        return _ParsedLease(account, revision, ttl, period, rate, max_sessions)

    @staticmethod
    def _parse_lease_denial(response: object) -> str | None:
        """Tam red biçimini (``ttl == 0`` + geçerli ``period``) tanır.

        Pozitif ayrıştırıcı ``account``/``revision``/``rate``/``max_sessions``
        ister; gerçek red yanıtı bunları taşımayabilir. Bu yüzden red, pozitif
        ayrıştırmadan önce ve yalnız kesin biçimde tanınır; eksik/bozuk alan
        yine ayrıştırma hatası sayılır (ağ hatasıyla karıştırılmaz).
        """

        if not isinstance(response, dict):
            return None
        if "ttl" not in response or "period" not in response:
            return None
        ttl = _validate_ttl(response.get("ttl"), MAX_LEASE_TTL_SECONDS)
        if ttl != 0.0:
            return None
        return _validate_period(response.get("period"))

    def _apply_denial_locked(
        self,
        entry: _Device,
        response: object,
        period: str,
        now: float,
    ) -> None:
        revision: int | None = None
        account_id: str | None = None
        if isinstance(response, dict):
            revision = _validate_revision(response.get("revision"))
            account_id = _validate_response_id(response.get("account"))
        if (
            revision is not None
            and account_id is not None
            and entry.account == account_id
        ):
            account = self._accounts.get(account_id)
            if account is not None and revision > account.revision:
                self._invalidate_account_locked(account)
                account.revision = revision
        self._fence_device_locked(entry, period, now, revision=revision)

    def _fence_device_locked(
        self,
        entry: _Device,
        period: str,
        now: float,
        *,
        revision: int | None = None,
    ) -> None:
        if revision is not None and entry.period == period:
            entry.seen_revision = max(entry.seen_revision, revision)
        entry.present = False
        entry.deadline = 0.0
        entry.next_refresh = now + LEASE_RETRY_BACKOFF
        self._close_sessions_for_digest_locked(entry.digest)
        entry.bearer = None

    def _apply_lease_locked(self, response: object, flight: _LeaseFlight) -> bool:
        try:
            now = self._mono_now()
            current_period = self._period_of(self._wall_now())
        except CloudStoreError:
            return False
        if self._closed:
            return False
        entry = self._devices.get(flight.digest)
        if entry is not flight.entry:
            return False
        if not flight.request_period:
            return False
        denial_period = self._parse_lease_denial(response)
        if denial_period is not None:
            if denial_period != flight.request_period:
                return False
            if denial_period != current_period:
                return False
            if entry.seq > flight.seq or entry.period > denial_period:
                return False
            self._apply_denial_locked(entry, response, denial_period, now)
            return False
        parsed = self._parse_lease_response(response)
        if parsed is None:
            return False
        if parsed.period != flight.request_period:
            return False
        if parsed.period != current_period:
            return False
        try:
            month_end = self._period_end(parsed.period, flight.request_wall)
        except CloudStoreError:
            return False
        wall_cap = month_end - flight.request_wall
        if wall_cap <= 0.0:
            return False
        effective = min(parsed.ttl, MAX_LEASE_TTL_SECONDS, wall_cap)
        deadline = flight.request_started + effective
        if effective <= 0.0 or deadline <= now:
            self._deny_device_locked(entry, parsed, now)
            return False
        floor = entry.seen_revision if entry.period == parsed.period else 0
        if parsed.revision < floor:
            self._deny_device_locked(entry, parsed, now)
            return False
        account = self._account_for_lease_locked(parsed, now)
        if account is None:
            self._deny_device_locked(entry, parsed, now)
            return False
        if entry.account is not None and entry.account != parsed.account:
            self._close_sessions_for_digest_locked(entry.digest)
        if entry.period != parsed.period or entry.revision != parsed.revision:
            self._close_sessions_for_digest_locked(entry.digest)
        entry.present = True
        entry.account = parsed.account
        entry.revision = parsed.revision
        entry.rate = parsed.rate
        entry.max_sessions = parsed.max_sessions
        entry.period = parsed.period
        entry.deadline = deadline
        entry.next_refresh = flight.request_started + min(
            self._auth_refresh_interval,
            max(0.05, effective * 0.5),
        )
        entry.seen_revision = max(floor, parsed.revision)
        entry.seq = flight.seq
        entry.last_used = now
        return True

    def _deny_device_locked(
        self,
        entry: _Device,
        parsed: _ParsedLease,
        now: float,
    ) -> None:
        self._fence_device_locked(
            entry,
            parsed.period,
            now,
            revision=parsed.revision,
        )

    def _lease_failure_locked(self, flight: _LeaseFlight) -> None:
        try:
            now = self._mono_now()
        except CloudStoreError:
            return
        entry = self._devices.get(flight.digest)
        if entry is not flight.entry:
            return
        retry = max(AUTH_RETRY_BACKOFF, self._auth_failure_backoff)
        entry.next_refresh = now + retry
        if entry.deadline <= now:
            entry.present = False
            entry.deadline = 0.0
            self._close_sessions_for_digest_locked(entry.digest)
            entry.bearer = None

    # --- SessionStore API ---------------------------------------------

    def open_session(self, token: str) -> object | None:
        digest = self._digest_token(token)
        if digest is None:
            return None
        forced = False
        for _attempt in range(2):
            try:
                now = self._mono_now()
                current_period = self._period_of(self._wall_now())
            except CloudStoreError:
                return None
            refresh = False
            with self._lock:
                if self._closed:
                    return None
                self._enforce_current_period_locked(current_period)
                entry = self._devices.get(digest)
                if entry is not None:
                    entry.last_used = now
                if entry is not None and self._entry_fresh_locked(
                    entry,
                    now,
                    current_period,
                ):
                    account = self._accounts.get(entry.account or "")
                    if account is None:
                        return None
                    self._prune_expired_sessions_locked(
                        account,
                        now,
                        current_period,
                    )
                    if len(account.sessions) >= account.max_sessions:
                        return None
                    return self._new_session_locked(
                        entry,
                        account,
                        token,
                        now,
                    )
                refresh = True
            if not refresh or forced:
                return None
            if not self._lease_for_digest(digest, token):
                return None
            forced = True
        return None

    def session_active(self, session_id: object) -> bool:
        if not isinstance(session_id, int) or isinstance(session_id, bool):
            return False
        try:
            now = self._mono_now()
            current_period = self._period_of(self._wall_now())
        except CloudStoreError:
            return False
        with self._lock:
            if self._closed:
                return False
            session = self._sessions.get(session_id)
            if session is None or session.closed:
                return False
            if not self._session_valid_locked(session, now, current_period):
                self._close_session_locked(session.id)
                return False
            return True

    def close_session(self, session_id: object) -> None:
        if not isinstance(session_id, int) or isinstance(session_id, bool):
            return None
        with self._lock:
            self._close_session_locked(session_id)
            self._wake.set()
        return None

    def _reserve_want_locked(
        self,
        account: _AccountState,
        size: int,
    ) -> int:
        needed = size - account.credit
        if needed <= 0:
            return 0
        room = self._max_account_reserve_bytes - account.credit
        if room <= 0 or needed > room:
            return 0
        want = max(needed, self._reserve_block_bytes)
        want = min(want, room, self._max_account_reserve_bytes)
        if want < needed or want <= 0:
            return 0
        return want

    def _detach_reserve_flight_locked(self, account: _AccountState) -> None:
        flight = account.reserve_inflight
        if flight is not None:
            account.reserve_inflight = None
            flight.success = False
            flight.event.set()

    def _reserve_context_ok_locked(self, flight: _ReserveFlight) -> bool:
        try:
            current_period = self._period_of(self._wall_now())
        except CloudStoreError:
            return False
        if self._closed:
            return False
        account = self._accounts.get(flight.account)
        if account is None or account.reserve_inflight is not flight:
            return False
        if current_period != flight.period:
            self._enforce_current_period_locked(current_period)
            return False
        if account.revision != flight.revision or account.period != flight.period:
            return False
        return True

    def _apply_reserve_locked(
        self,
        account: _AccountState,
        flight: _ReserveFlight,
        response: object,
    ) -> bool:
        if not self._reserve_context_ok_locked(flight):
            return False
        if not isinstance(response, dict):
            return False
        grants = response.get("grants")
        if not isinstance(grants, dict):
            return False
        if set(grants.keys()) - {flight.id}:
            return False
        if flight.id not in grants:
            return False
        grant = grants.get(flight.id)
        if isinstance(grant, bool) or not isinstance(grant, int):
            return False
        if grant <= 0 or grant > flight.want:
            return False
        room = self._max_account_reserve_bytes - account.credit
        if grant > room:
            return False
        if flight.id in account.applied_ids:
            return False
        account.credit += grant
        account.applied_ids[flight.id] = None
        while len(account.applied_ids) > _APPLIED_RESERVE_HISTORY:
            account.applied_ids.popitem(last=False)
        try:
            account.last_activity = self._mono_now()
        except CloudStoreError:
            pass
        return True

    @staticmethod
    def _reserve_is_denial(response: object, flight: _ReserveFlight) -> bool:
        if not isinstance(response, dict):
            return False
        grants = response.get("grants")
        if not isinstance(grants, dict):
            return False
        if set(grants.keys()) - {flight.id}:
            return False
        if flight.id not in grants:
            return True
        grant = grants[flight.id]
        if isinstance(grant, bool) or not isinstance(grant, int):
            return False
        return grant == 0

    @staticmethod
    def _reserve_is_control_error(response: object, flight: _ReserveFlight) -> bool:
        if not isinstance(response, dict):
            return True
        if "grants" not in response:
            return True
        grants = response.get("grants")
        if not isinstance(grants, dict):
            return True
        if set(grants.keys()) - {flight.id}:
            return True
        if flight.id not in grants:
            return False
        grant = grants[flight.id]
        if isinstance(grant, bool) or not isinstance(grant, int):
            return True
        if grant < 0 or grant > flight.want:
            return True
        return False

    def _perform_reserve(self, flight: _ReserveFlight) -> bool:
        payload: dict[str, object] = {
            "generation": self._generation,
            "revision": flight.revision,
            "period": flight.period,
            "items": [{"id": flight.id, "want": flight.want}],
        }
        response: object | None = None
        received = False
        aborted_locally = False
        unauthorized = False
        token = flight.bearer
        flight.bearer = None
        for _attempt in range(self._reserve_attempts):
            with self._lock:
                if not self._reserve_context_ok_locked(flight) or token is None:
                    aborted_locally = True
                    break
            try:
                response = self._transport.post(
                    DEVICE_RESERVE_PATH,
                    payload,
                    token=token,
                    timeout=self._request_timeout,
                )
            except DeviceUnauthorizedError:
                unauthorized = True
                break
            except Exception:
                response = None
                continue
            received = True
            break
        success = False
        with self._lock:
            try:
                account = self._accounts.get(flight.account)
                unknown = False
                denied = False
                if unauthorized:
                    try:
                        now = self._mono_now()
                    except CloudStoreError:
                        pass
                    else:
                        entry = self._devices.get(flight.digest)
                        if entry is not None:
                            self._fence_device_locked(entry, entry.period, now)
                    denied = True
                elif received:
                    if self._reserve_is_denial(response, flight):
                        denied = True
                    elif self._reserve_is_control_error(response, flight):
                        unknown = True
                    elif account is not None and self._reserve_context_ok_locked(
                        flight
                    ):
                        success = self._apply_reserve_locked(
                            account,
                            flight,
                            response,
                        )
                        if not success:
                            unknown = True
                    else:
                        unknown = True
                elif not aborted_locally:
                    unknown = True
                if account is not None:
                    pending = account.pending_reserve
                    if success or denied:
                        if pending is not None and pending.id == flight.id:
                            account.pending_reserve = None
                    elif unknown and self._reserve_context_ok_locked(flight):
                        if pending is not None and pending.id == flight.id:
                            keep = pending
                        else:
                            keep = _PendingReserve(
                                flight.id,
                                flight.account,
                                flight.revision,
                                flight.period,
                                flight.want,
                                0.0,
                            )
                            account.pending_reserve = keep
                        try:
                            now = self._mono_now()
                        except CloudStoreError:
                            keep.next_retry_at = float("inf")
                        else:
                            keep.next_retry_at = now + RESERVE_UNKNOWN_COOLDOWN
                    elif pending is not None and pending.id == flight.id:
                        account.pending_reserve = None
                    pending_after = account.pending_reserve
                    if pending_after is not None and (
                        pending_after.revision != account.revision
                        or pending_after.period != account.period
                        or pending_after.account != account.account
                    ):
                        account.pending_reserve = None
            finally:
                account = self._accounts.get(flight.account)
                if account is not None and account.reserve_inflight is flight:
                    account.reserve_inflight = None
                flight.success = success
                flight.event.set()
        return success

    def debit(self, session_id: object, size: int) -> float | None:
        if isinstance(size, bool) or not isinstance(size, int):
            raise ValueError("size must be an integer")
        if size < 0:
            raise ValueError("size must be non-negative")
        if not isinstance(session_id, int) or isinstance(session_id, bool):
            return None
        own_reservations = 0
        for _round in range(_MAX_DEBIT_ROUNDS):
            try:
                now = self._mono_now()
                current_period = self._period_of(self._wall_now())
            except CloudStoreError:
                return None
            wait_flight: _ReserveFlight | None = None
            own_flight: _ReserveFlight | None = None
            charge = False
            with self._lock:
                if self._closed:
                    return None
                session = self._sessions.get(session_id)
                if session is None or session.closed:
                    return None
                if not self._session_valid_locked(
                    session,
                    now,
                    current_period,
                ):
                    self._close_session_locked(session.id)
                    return None
                account = self._accounts.get(session.account)
                if account is None:
                    self._close_session_locked(session.id)
                    return None
                if size == 0:
                    session.deadline = now + self._session_lease_seconds
                    account.last_activity = now
                    return 0.0
                if size > self._max_account_reserve_bytes:
                    return None
                self._refill_bucket_locked(account, now)
                if size > account.capacity:
                    return None
                if account.tokens < size:
                    retry = (size - account.tokens) / account.rate
                    if retry <= 0.0:
                        retry = 1.0 / account.rate
                    account.last_activity = now
                    return float(retry)
                if account.credit < size:
                    if own_reservations >= 1:
                        return None
                    pending = account.pending_reserve
                    if pending is not None:
                        if (
                            pending.revision != account.revision
                            or pending.period != account.period
                            or pending.period != current_period
                        ):
                            account.pending_reserve = None
                            pending = None
                        else:
                            if now < pending.next_retry_at:
                                return None
                            if size - account.credit > pending.want:
                                return None
                    flight = account.reserve_inflight
                    if flight is not None:
                        wait_flight = flight
                    else:
                        entry = self._devices.get(session.digest)
                        token = entry.bearer if entry is not None else None
                        if token is None:
                            return None
                        if pending is not None:
                            reserve_id = pending.id
                            want = pending.want
                            if want <= 0:
                                return None
                        else:
                            want = self._reserve_want_locked(account, size)
                            if want <= 0:
                                return None
                            reserve_id = str(uuid.uuid4())
                        flight = _ReserveFlight(
                            reserve_id,
                            account.account,
                            account.revision,
                            account.period,
                            want,
                            token,
                            session.digest,
                        )
                        account.reserve_inflight = flight
                        account.last_activity = now
                        own_flight = flight
                else:
                    charge = True
            if charge:
                with self._lock:
                    session = self._sessions.get(session_id)
                    if session is None or session.closed:
                        return None
                    try:
                        now_after = self._mono_now()
                        period_after = self._period_of(self._wall_now())
                    except CloudStoreError:
                        return None
                    if not self._session_valid_locked(
                        session,
                        now_after,
                        period_after,
                    ):
                        self._close_session_locked(session.id)
                        return None
                    account = self._accounts.get(session.account)
                    if account is None:
                        self._close_session_locked(session.id)
                        return None
                    self._refill_bucket_locked(account, now_after)
                    if account.tokens < size:
                        retry = (size - account.tokens) / account.rate
                        if retry <= 0.0:
                            retry = 1.0 / account.rate
                        return float(retry)
                    if account.credit < size:
                        continue
                    account.tokens -= size
                    account.credit -= size
                    session.deadline = now_after + self._session_lease_seconds
                    account.last_activity = now_after
                    return 0.0
            if own_flight is not None:
                own_reservations += 1
                if not self._perform_reserve(own_flight):
                    return None
                continue
            if wait_flight is not None:
                if not wait_flight.event.wait(timeout=self._reserve_wait_timeout):
                    return None
                if not wait_flight.success:
                    return None
                continue
            return None
        return None

    # --- Bakım döngüsü --------------------------------------------------

    def maintenance_once(self, *, force: bool = False) -> None:
        due: list[str] = []
        with self._lock:
            if self._closed:
                return
            try:
                now = self._mono_now()
                current_period = self._period_of(self._wall_now())
            except CloudStoreError:
                return
            self._enforce_current_period_locked(current_period)
            self._close_expired_sessions_locked(now, current_period)
            for digest in self._active_digests_locked():
                entry = self._devices.get(digest)
                if entry is None or entry.bearer is None:
                    continue
                if digest in self._lease_inflight:
                    continue
                if (
                    force
                    or entry.period != current_period
                    or now >= entry.next_refresh
                    or entry.deadline <= now
                ):
                    due.append(digest)
        for digest in sorted(due):
            with self._lock:
                entry = self._devices.get(digest)
                if entry is None or entry.bearer is None:
                    continue
                token = entry.bearer
            self._lease_for_digest(digest, token, force=True)
        with self._lock:
            if self._closed:
                return
            try:
                now = self._mono_now()
            except CloudStoreError:
                return
            try:
                current_period = self._period_of(self._wall_now())
            except CloudStoreError:
                current_period = None
            self._prune_caches_locked(now, current_period)

    def is_ready(self) -> bool:
        """Yerel canlılık: ağ G/Ç'si ve taze cihaz yetkisi gerektirmez.

        Boş ama açık bir depo ``True`` döner. Yalnız depo kapalıysa, kilit
        anında alınamıyorsa, yerel saatler geçersizse veya önbellekteki bir
        hesabın dönemi duvar saatinden ilerideyse (saat geri gitti) ``False``
        döner. Cihaz başına yetki tazeliği ayrı bir kavramdır; onu
        ``open_session``/``debit``/``session_active`` uygular ve bu yöntem
        hiçbir cihazın varlığını ya da tazeliğini gerektirmez.
        """

        if not self._lock.acquire(blocking=False):
            return False
        try:
            if self._closed:
                return False
            try:
                current_period = self._period_of(self._wall_now())
                self._mono_now()
            except CloudStoreError:
                return False
            for account in self._accounts.values():
                if account.period > current_period:
                    return False
            return True
        finally:
            self._lock.release()

    # --- Önbellek sınırları ---------------------------------------------

    def _make_room_for_device_locked(self, digest: str) -> None:
        if len(self._devices) < self._max_cached_devices:
            return
        protected = set(self._lease_inflight)
        for session in self._sessions.values():
            if not session.closed:
                protected.add(session.digest)
        candidates = [
            (entry.last_used, key)
            for key, entry in self._devices.items()
            if key != digest and key not in protected
        ]
        if not candidates:
            return
        candidates.sort()
        excess = len(self._devices) - self._max_cached_devices + 1
        for _used, key in candidates[:excess]:
            entry = self._devices.pop(key, None)
            if entry is not None:
                entry.bearer = None

    def _account_evictable_locked(
        self,
        account: _AccountState,
        now: float,
    ) -> bool:
        if (
            account.sessions
            or account.reserve_inflight is not None
            or account.pending_reserve is not None
            or account.credit > 0
        ):
            return False
        if now > account.bucket_updated_at:
            tokens = min(
                account.capacity,
                account.tokens + (now - account.bucket_updated_at) * account.rate,
            )
        else:
            tokens = account.tokens
        return tokens >= account.capacity

    def _make_room_for_account_locked(
        self,
        protect: str | None = None,
        now: float = 0.0,
    ) -> None:
        if len(self._accounts) < self._max_cached_accounts:
            return
        candidates = [
            (account.last_activity, account_id)
            for account_id, account in self._accounts.items()
            if account_id != protect
            and self._account_evictable_locked(account, now)
        ]
        if not candidates:
            return
        candidates.sort()
        excess = len(self._accounts) - self._max_cached_accounts + 1
        for _activity, account_id in candidates[:excess]:
            self._accounts.pop(account_id, None)

    def _prune_caches_locked(
        self,
        now: float,
        current_period: str | None,
    ) -> None:
        if current_period is not None:
            self._enforce_current_period_locked(current_period)
        protected_digests = set(self._lease_inflight)
        for session in self._sessions.values():
            if not session.closed:
                protected_digests.add(session.digest)
        for digest, entry in list(self._devices.items()):
            if digest in protected_digests:
                continue
            if entry.deadline <= now and entry.next_refresh <= now:
                self._devices.pop(digest, None)
        if len(self._devices) > self._max_cached_devices:
            candidates = [
                (entry.last_used, digest)
                for digest, entry in self._devices.items()
                if digest not in protected_digests
            ]
            candidates.sort()
            excess = len(self._devices) - self._max_cached_devices
            for _used, digest in candidates[:excess]:
                entry = self._devices.pop(digest, None)
                if entry is not None:
                    entry.bearer = None
        for account_id, account in list(self._accounts.items()):
            if not self._account_evictable_locked(account, now):
                continue
            if now - account.last_activity < self._account_retention_seconds:
                continue
            self._accounts.pop(account_id, None)
        if len(self._accounts) > self._max_cached_accounts:
            candidates = [
                (account.last_activity, account_id)
                for account_id, account in self._accounts.items()
                if self._account_evictable_locked(account, now)
            ]
            candidates.sort()
            excess = len(self._accounts) - self._max_cached_accounts
            for _activity, account_id in candidates[:excess]:
                self._accounts.pop(account_id, None)
