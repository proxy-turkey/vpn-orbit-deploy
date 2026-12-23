"""Ticari veri düzlemi için uzak bulut defteri uyarlayıcısı.

`CloudStore`, `commercial.gateway.SessionStore` sözleşmesini değiştirmeden
uygulayan senkron bir uyarlayıcıdır; doğrudan `Gateway(store=...)` ile enjekte
edilebilir. Ağ üzerinden yalnızca HTTPS JSON POST çağrıları yapar:

* `POST /v1/lease`     `{generation}` -> `{ttl}` (0 reddedilir, en fazla 60 sn)
* `POST /v1/authorize` `{generation, digests}` ->
  `{devices: {digest: {account, revision, rate, max_sessions}}, ttl, period}`
* `POST /v1/reserve`   `{generation, items: [{id, account, revision, period,
  want}]}` -> `{grants: {id: bytes}}` (eksik/0 reddedilir)

Güvenlik ve muhasebe sözleşmeleri:

* Kira ve yetki süreleri, gerçek HTTP isteği başlamadan alınan monotonik
  zamanla çapalanır; yanıt gecikmesi veya büyük `ttl` değeri süreyi uzatamaz.
* Kira en fazla 60 saniyedir. Yetki `ttl` değeri ayrıca yanıtın ait olduğu UTC
  ayının bitişine kadar sınırlanır; yerel duvar saati ay ile uyuşmazsa erişim
  reddedilir, süre uzatılmaz.
* Kira düşerse eski nesil (epoch) ve uçuştaki yanıtlar asla geri getirilmez;
  açık oturumlar, ayrılmış kota kredisi ve cihaz yetkileri temizlenir.
* Hesap başına oran kovası tek ve paylaşımlıdır; iki yön aynı kovayı kullanır.
  Yetki yenilemeleri kovayı sıfırlamaz; plan oranı değişirse kapasite depodaki
  gibi ayarlanır.
* Yetki revizyonu artarsa eski oturumlar kapatılır ve eski kota kredisi
  silinir; dönem değişince de oturumlar ve kredi geçersizleşir. Eski/düşük
  revizyonlu veya eski sıra numaralı yanıtlar daha yeni durumu ezemez.
* Kota rezervasyonu hesap başına tek uçuştadır; kimlik UUID'si aynı yaşam
  dönemi/dönem/revizyon için yeniden denemelerde korunur ve başarılı yanıt en
  fazla bir kez uygulanır. Hesap başına tutulan kredi 64 MiB'ı aşamaz.
* `debit` sıcak yolu ağ çağrısı yapmaz; blok kredisi yetersizse yalnızca
  gerektiğinde `/v1/reserve` çağrılır. `session_active` ve sıfır baytlık
  kalp atışı tamamen yereldir.
* Kira/yetki yenilemeleri tek, sınırlı bir arka plan işçisiyle yapılır;
  bilinmeyen özetlerin açılışta `/v1/authorize` çağırması sınırlı bir bekleyen
  iş kotasına tabidir ve eşzamanlı istekler tek uçuşta birleştirilir.
* Belirteç, özet veya yanıt içeriği hata mesajlarına/loglara yazılmaz.
"""

from __future__ import annotations

import collections
import hashlib
import http.client
import json
import math
import re
import ssl
import threading
import time
import uuid
from collections.abc import Callable
from datetime import datetime, timezone
from typing import Protocol
from urllib.parse import urlsplit, urlunsplit

MAX_REQUEST_BYTES = 64 * 1024
MAX_RESPONSE_BYTES = 256 * 1024
MAX_LEASE_TTL_SECONDS = 60.0
MAX_AUTHORIZE_TTL_SECONDS = 60.0
MAX_AUTHORIZE_BATCH = 32
MAX_AUTHORIZE_BACKLOG_DEFAULT = 32
AUTH_REFRESH_INTERVAL = 30.0
AUTH_RETRY_BACKOFF = 5.0
LEASE_RETRY_BACKOFF = 5.0
AUTH_FAILURE_BACKOFF_DEFAULT = 1.0
WORKER_MAX_INTERVAL = 30.0
DEFAULT_SESSION_LEASE_SECONDS = 60.0
DEFAULT_REQUEST_TIMEOUT = 2.0
DEFAULT_RESERVE_ATTEMPTS = 2
RESERVE_BLOCK_BYTES = 8 * 1024 * 1024
MAX_ACCOUNT_RESERVE_BYTES = 64 * 1024 * 1024
MIN_BURST_BYTES = 4096
DEFAULT_ACCOUNT_RETENTION_SECONDS = 300.0
DEFAULT_MAX_CACHED_DEVICES = 4096
DEFAULT_MAX_CACHED_ACCOUNTS = 4096
MAX_TOKEN_LENGTH = 512
OPEN_AUTHORIZE_BURST = 32
OPEN_AUTHORIZE_REFILL_RATE = 1.0
RESERVE_UNKNOWN_COOLDOWN = 1.0
MAX_RATE_BYTES_PER_SECOND = 1_000_000_000.0
MAX_SESSIONS_LIMIT = 1_000_000
MAX_ACCOUNT_RETENTION_SECONDS = 2_592_000.0
# Worker authorize wire contract guarantees SHA-256 hex digests; an empty
# digest list is not guaranteed by that contract. Use a designated all-zero
# valid-format probe digest that cannot belong to any real account/device and
# expect an absent authorization entry. A valid authorization envelope proves
# the D1 account/device table path without referencing real credentials.
PROBE_DIGEST = "0" * 64
_APPLIED_RESERVE_HISTORY = 16
_MAX_SESSION_ID = 2**63 - 1

_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_PERIOD_RE = re.compile(r"[0-9]{4}-(?:0[1-9]|1[0-2])")


class CloudStoreError(Exception):
    """Bulut defteri hatalarının ortak tabanı."""


class CloudConfigurationError(CloudStoreError, ValueError):
    """Geçersiz uç nokta, belirteç, üretim veya sınır yapılandırması."""


class CloudTransportError(CloudStoreError):
    """HTTPS taşıma katmanı hatası; gizli değer içermez."""


class CloudProtocolError(CloudStoreError):
    """Beklenmeyen veya sınır dışı servis yanıtı; gizli değer içermez."""


class CloudTransport(Protocol):
    """Test edilebilir JSON POST taşıması; `path` `/v1/...` biçimindedir."""

    def post(
        self,
        path: str,
        payload: dict[str, object],
        *,
        timeout: float,
    ) -> object: ...


def _validate_base_url(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 2048:
        raise CloudConfigurationError("base_url must be a bounded URL string")
    if any(ord(ch) <= 0x20 or ord(ch) >= 0x7F for ch in value):
        raise CloudConfigurationError("base_url contains invalid characters")
    if "?" in value or "#" in value or "\\" in value:
        raise CloudConfigurationError("base_url must not contain query or fragment")
    try:
        parts = urlsplit(value)
        port = parts.port
    except ValueError:
        raise CloudConfigurationError("base_url is malformed") from None
    if parts.scheme != "https":
        raise CloudConfigurationError("base_url must use https")
    if not parts.hostname or not parts.hostname.isascii():
        raise CloudConfigurationError("base_url host is invalid")
    if parts.username is not None or parts.password is not None:
        raise CloudConfigurationError("base_url must not contain credentials")
    if port is not None and not 1 <= port <= 65535:
        raise CloudConfigurationError("base_url port is invalid")
    path = parts.path
    if path and not path.startswith("/"):
        raise CloudConfigurationError("base_url path is invalid")
    if any(segment in {".", ".."} for segment in path.split("/")):
        raise CloudConfigurationError("base_url path is invalid")
    return urlunsplit(("https", parts.netloc, path.rstrip("/"), "", ""))


def _validate_bearer_token(value: object) -> str:
    if not isinstance(value, str) or not value or len(value) > 4096:
        raise CloudConfigurationError("service token must be a bounded string")
    if any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in value):
        raise CloudConfigurationError(
            "service token must contain visible ASCII characters only"
        )
    return value


def _validate_identifier(value: object, name: str) -> str:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        raise CloudConfigurationError(f"{name} is invalid")
    return value


def _require_positive_number(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CloudConfigurationError(f"{name} must be a number")
    try:
        number = float(value)
    except (OverflowError, ValueError):
        raise CloudConfigurationError(f"{name} must be positive and finite") from None
    if not math.isfinite(number) or number <= 0:
        raise CloudConfigurationError(f"{name} must be positive and finite")
    return number


def _require_non_negative_number(value: object, name: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise CloudConfigurationError(f"{name} must be a number")
    try:
        number = float(value)
    except (OverflowError, ValueError):
        raise CloudConfigurationError(
            f"{name} must be non-negative and finite"
        ) from None
    if not math.isfinite(number) or number < 0:
        raise CloudConfigurationError(f"{name} must be non-negative and finite")
    return number


def _require_int(
    value: object,
    name: str,
    *,
    minimum: int,
    maximum: int,
) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise CloudConfigurationError(f"{name} must be an integer")
    if value < minimum or value > maximum:
        raise CloudConfigurationError(f"{name} is out of range")
    return value


def _validate_response_id(value: object) -> str | None:
    if not isinstance(value, str) or _ID_RE.fullmatch(value) is None:
        return None
    return value


def _validate_response_digest(value: object) -> str | None:
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        return None
    return value


def _validate_period(value: object) -> str | None:
    if not isinstance(value, str) or _PERIOD_RE.fullmatch(value) is None:
        return None
    return value


def _validate_revision(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value < 0 or value > 2**63 - 1:
        return None
    return value


def _validate_rate(value: object) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if value <= 0:
        return None
    if isinstance(value, int):
        if value > MAX_RATE_BYTES_PER_SECOND:
            return None
        return float(value)
    rate = float(value)
    if not math.isfinite(rate) or rate <= 0 or rate > MAX_RATE_BYTES_PER_SECOND:
        return None
    return rate


def _validate_max_sessions(value: object) -> int | None:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    if value <= 0 or value > MAX_SESSIONS_LIMIT:
        return None
    return value


def _validate_ttl(value: object, limit: float) -> float | None:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    if isinstance(value, int):
        if value < 0:
            return None
        if value >= limit:
            return float(limit)
        return float(value)
    ttl = float(value)
    if not math.isfinite(ttl) or ttl < 0:
        return None
    return min(ttl, limit)


def _reject_json_constant(_value: str) -> object:
    raise CloudProtocolError("non-finite JSON number")


class _HttpsJsonTransport:
    """Sertifika doğrulamalı, yönlendirmesiz, sınırlı HTTPS JSON taşıması."""

    __slots__ = ("_base_path", "_host", "_port", "_token", "_max_response")

    def __init__(
        self,
        base_url: str,
        token: str,
        max_response_bytes: int = MAX_RESPONSE_BYTES,
    ) -> None:
        parts = urlsplit(base_url)
        self._base_path = parts.path.rstrip("/")
        self._host = parts.hostname or ""
        self._port = parts.port or 443
        self._token = token
        self._max_response = max_response_bytes

    def post(
        self,
        path: str,
        payload: dict[str, object],
        *,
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
            "Authorization": f"Bearer {self._token}",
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


class _DeviceAuth:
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
    )

    def __init__(
        self,
        digest: str,
        *,
        present: bool,
        account: str | None,
        revision: int,
        rate: float,
        max_sessions: int,
        period: str,
        deadline: float,
        next_refresh: float,
        seen_revision: int,
        seq: int,
        last_used: float,
    ) -> None:
        self.digest = digest
        self.present = present
        self.account = account
        self.revision = revision
        self.rate = rate
        self.max_sessions = max_sessions
        self.period = period
        self.deadline = deadline
        self.next_refresh = next_refresh
        self.seen_revision = seen_revision
        self.seq = seq
        self.last_used = last_used


class _AccountState:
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
        "lease_epoch",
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
        lease_epoch: int,
        deadline: float,
    ) -> None:
        self.id = session_id
        self.digest = digest
        self.account = account
        self.revision = revision
        self.period = period
        self.lease_epoch = lease_epoch
        self.deadline = deadline
        self.closed = False


class _AuthFlight:
    __slots__ = (
        "seq",
        "lease_epoch",
        "event",
        "ok",
        "open_counted",
        "request_started",
        "request_period",
        "digests",
    )

    def __init__(
        self,
        seq: int,
        digests: tuple[str, ...],
        event: threading.Event,
        lease_epoch: int,
        *,
        open_counted: bool = False,
    ) -> None:
        self.seq = seq
        self.lease_epoch = lease_epoch
        self.event = event
        self.ok = False
        self.open_counted = open_counted
        self.request_started = 0.0
        self.request_period = ""
        self.digests = digests


class _PendingReserve:
    __slots__ = (
        "id",
        "account",
        "revision",
        "period",
        "lease_epoch",
        "want",
        "next_retry_at",
    )

    def __init__(
        self,
        reserve_id: str,
        account: str,
        revision: int,
        period: str,
        lease_epoch: int,
        want: int,
        next_retry_at: float,
    ) -> None:
        self.id = reserve_id
        self.account = account
        self.revision = revision
        self.period = period
        self.lease_epoch = lease_epoch
        self.want = want
        self.next_retry_at = next_retry_at


class _ReserveFlight:
    __slots__ = (
        "id",
        "account",
        "revision",
        "period",
        "lease_epoch",
        "want",
        "event",
        "success",
    )

    def __init__(
        self,
        reserve_id: str,
        account: str,
        revision: int,
        period: str,
        lease_epoch: int,
        want: int,
    ) -> None:
        self.id = reserve_id
        self.account = account
        self.revision = revision
        self.period = period
        self.lease_epoch = lease_epoch
        self.want = want
        self.event = threading.Event()
        self.success = False


class _ParsedDevice:
    __slots__ = ("account", "revision", "rate", "max_sessions")

    def __init__(
        self,
        account: str,
        revision: int,
        rate: float,
        max_sessions: int,
    ) -> None:
        self.account = account
        self.revision = revision
        self.rate = rate
        self.max_sessions = max_sessions


class _ParsedAuthorize:
    __slots__ = ("devices", "deadline", "next_refresh", "period")

    def __init__(
        self,
        devices: dict[str, _ParsedDevice],
        deadline: float,
        next_refresh: float,
        period: str,
    ) -> None:
        self.devices = devices
        self.deadline = deadline
        self.next_refresh = next_refresh
        self.period = period


class CloudStore:
    """`SessionStore` uyumlu, senkron bulut defteri uyarlayıcısı."""

    MAX_TOKEN_LENGTH = MAX_TOKEN_LENGTH

    def __init__(
        self,
        base_url: str,
        token: str,
        generation: str,
        *,
        transport: CloudTransport | None = None,
        wall_clock: Callable[[], float] | None = None,
        monotonic: Callable[[], float] | None = None,
        request_timeout: float = DEFAULT_REQUEST_TIMEOUT,
        reserve_attempts: int = DEFAULT_RESERVE_ATTEMPTS,
        reserve_block_bytes: int = RESERVE_BLOCK_BYTES,
        max_account_reserve_bytes: int = MAX_ACCOUNT_RESERVE_BYTES,
        session_lease_seconds: float = DEFAULT_SESSION_LEASE_SECONDS,
        auth_refresh_interval: float = AUTH_REFRESH_INTERVAL,
        max_authorize_backlog: int = MAX_AUTHORIZE_BACKLOG_DEFAULT,
        auth_failure_backoff: float = AUTH_FAILURE_BACKOFF_DEFAULT,
        account_retention_seconds: float = DEFAULT_ACCOUNT_RETENTION_SECONDS,
        max_cached_devices: int = DEFAULT_MAX_CACHED_DEVICES,
        max_cached_accounts: int = DEFAULT_MAX_CACHED_ACCOUNTS,
        start_worker: bool = True,
    ) -> None:
        validated_url = _validate_base_url(base_url)
        validated_token = _validate_bearer_token(token)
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
        if lease_seconds > 60.0:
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
        if transport is None:
            transport = _HttpsJsonTransport(
                validated_url,
                validated_token,
                MAX_RESPONSE_BYTES,
            )
        self._transport = transport

        self.session_lease_seconds = lease_seconds
        self._reserve_wait_timeout = timeout * attempts + 1.0
        self._auth_wait_timeout = timeout * attempts + 1.0

        self._lock = threading.RLock()
        self._closed = False
        self._devices: dict[str, _DeviceAuth] = {}
        self._accounts: dict[str, _AccountState] = {}
        self._sessions: dict[int, _Session] = {}
        self._next_session_id = 1
        self._lease_active = False
        self._lease_deadline = 0.0
        self._lease_ttl = 0.0
        self._lease_epoch = 0
        self._lease_next_refresh = float("-inf")
        self._lease_inflight = False
        self._lease_generation: str | None = None
        self._lease_control_ok = False
        self._probe_ok = False
        self._probe_deadline = 0.0
        self._probe_next_refresh = float("-inf")
        self._probe_period: str | None = None
        self._probe_generation: str | None = None
        self._probe_lease_epoch = -1
        self._probe_epoch = 0
        self._probe_inflight = False
        self._authorize_inflight: dict[str, _AuthFlight] = {}
        self._open_auth_inflight = 0
        self._open_auth_tokens = float(OPEN_AUTHORIZE_BURST)
        self._open_auth_budget_updated: float | None = None
        self._auth_seq = 0
        self._stop_event = threading.Event()
        self._worker: threading.Thread | None = None
        if start_worker:
            self.start()

    def __enter__(self) -> CloudStore:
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
                name="commercial-cloud-store",
                daemon=True,
            )
            self._worker = worker
            worker.start()

    def close(self, *, wait: bool = True) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            self._lease_active = False
            self._lease_epoch += 1
            self._clear_data_plane_locked()
            worker = self._worker
            self._worker = None
        self._stop_event.set()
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
            self._stop_event.wait(delay)

    def _next_wait_delay(self) -> float | None:
        with self._lock:
            if self._closed:
                return None
            try:
                now = self._mono_now()
            except CloudStoreError:
                return 1.0
            candidates = [WORKER_MAX_INTERVAL]
            candidates.append(self._lease_next_refresh - now)
            if self._lease_active:
                candidates.append(self._probe_next_refresh - now)
            for session in self._sessions.values():
                entry = self._devices.get(session.digest)
                if entry is not None:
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
        try:
            moment = datetime.fromtimestamp(wall, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            raise CloudStoreError("wall clock time is out of range") from None
        return moment.strftime("%Y-%m")

    @staticmethod
    def _period_end(period: str, wall: float) -> float:
        year = int(period[:4])
        month = int(period[5:7])
        try:
            start = datetime(year, month, 1, tzinfo=timezone.utc)
            if month == 12:
                end = datetime(year + 1, 1, 1, tzinfo=timezone.utc)
            else:
                end = datetime(year, month + 1, 1, tzinfo=timezone.utc)
            start_ts = start.timestamp()
            end_ts = end.timestamp()
        except (OverflowError, OSError, ValueError):
            raise CloudStoreError("wall clock period is out of range") from None
        if not start_ts <= wall < end_ts:
            raise CloudStoreError("wall clock period mismatch")
        return end_ts

    # --- Kira durumu ----------------------------------------------------

    def _lease_valid_locked(self, now: float) -> bool:
        if not self._lease_active:
            return False
        if now >= self._lease_deadline:
            self._lose_lease_locked()
            return False
        return True

    def _lose_lease_locked(self) -> None:
        if not self._lease_active:
            return
        self._lease_active = False
        self._lease_ttl = 0.0
        self._lease_deadline = 0.0
        self._lease_epoch += 1
        self._clear_data_plane_locked()

    def _clear_data_plane_locked(self) -> None:
        for session in self._sessions.values():
            session.closed = True
        self._sessions.clear()
        for account in self._accounts.values():
            account.sessions.clear()
            account.credit = 0
            account.pending_reserve = None
            self._detach_reserve_inflight_locked(account)
        self._devices.clear()
        for flight in set(self._authorize_inflight.values()):
            flight.ok = False
            self._release_open_auth_slot_locked(flight)
            flight.event.set()
        self._authorize_inflight.clear()
        self._lease_generation = None
        self._lease_control_ok = False
        self._clear_probe_locked()

    def _release_open_auth_slot_locked(self, flight: _AuthFlight) -> None:
        if flight.open_counted:
            flight.open_counted = False
            self._open_auth_inflight = max(0, self._open_auth_inflight - 1)

    def _detach_reserve_inflight_locked(self, account: _AccountState) -> None:
        flight = account.reserve_inflight
        if flight is not None:
            account.reserve_inflight = None
            flight.success = False
            flight.event.set()

    def _clear_probe_locked(
        self,
        *,
        next_refresh: float = float("-inf"),
    ) -> None:
        self._probe_ok = False
        self._probe_deadline = 0.0
        self._probe_period = None
        self._probe_generation = None
        self._probe_lease_epoch = -1
        self._probe_next_refresh = next_refresh
        self._probe_epoch += 1
        self._probe_inflight = False

    def _control_error_locked(self, now: float) -> None:
        self._probe_ok = False
        self._probe_deadline = 0.0
        self._probe_period = None
        self._probe_generation = None
        self._probe_lease_epoch = -1
        self._probe_next_refresh = now if self._lease_active else float("-inf")
        self._probe_epoch += 1
        self._probe_inflight = False

    def _control_error_now_locked(self) -> None:
        try:
            now = self._mono_now()
        except CloudStoreError:
            self._clear_probe_locked()
            return
        self._control_error_locked(now)

    def _probe_failure_locked(self, now: float) -> None:
        self._probe_ok = False
        self._probe_deadline = 0.0
        self._probe_period = None
        self._probe_generation = None
        self._probe_lease_epoch = -1
        self._probe_next_refresh = now + AUTH_RETRY_BACKOFF
        self._probe_epoch += 1
        self._probe_inflight = False

    def _lease_failure_locked(self, now: float) -> None:
        if self._lease_active and now >= self._lease_deadline:
            self._lose_lease_locked()
        self._lease_generation = None
        self._lease_control_ok = False
        self._control_error_locked(now)
        if self._lease_active:
            remaining = max(0.0, self._lease_deadline - now)
            retry = min(LEASE_RETRY_BACKOFF, max(0.05, remaining * 0.5))
        else:
            retry = LEASE_RETRY_BACKOFF
        self._lease_next_refresh = now + retry

    def _refresh_lease(self, *, force: bool = False) -> None:
        with self._lock:
            if self._closed or self._lease_inflight:
                return
            try:
                now = self._mono_now()
            except CloudStoreError:
                return
            if self._lease_active and now >= self._lease_deadline:
                self._lose_lease_locked()
            if not force:
                if self._lease_active and now < self._lease_next_refresh:
                    return
                if not self._lease_active and now < self._lease_next_refresh:
                    return
            was_active = self._lease_active
            epoch = self._lease_epoch
            self._lease_inflight = True
        response: object | None = None
        failed = False
        try:
            started = self._mono_now()
        except CloudStoreError:
            started = 0.0
            failed = True
        if not failed:
            try:
                response = self._transport.post(
                    "/v1/lease",
                    {"generation": self._generation},
                    timeout=self._request_timeout,
                )
            except Exception:
                failed = True
        with self._lock:
            try:
                try:
                    now = self._mono_now()
                except CloudStoreError:
                    failed = True
                    now = 0.0
                if self._closed:
                    return
                if failed:
                    self._lease_failure_locked(now)
                    return
                ttl = self._parse_lease_response(response)
                if ttl is None:
                    self._lease_failure_locked(now)
                    return
                if self._lease_epoch != epoch:
                    return
                if was_active:
                    if not self._lease_valid_locked(now):
                        return
                    if self._lease_epoch != epoch:
                        return
                else:
                    if self._lease_active or self._lease_epoch != epoch:
                        return
                if ttl <= 0.0:
                    if self._lease_active:
                        self._lose_lease_locked()
                    else:
                        self._lease_epoch += 1
                        self._clear_data_plane_locked()
                    self._lease_active = False
                    self._lease_deadline = 0.0
                    self._lease_ttl = 0.0
                    self._lease_next_refresh = now + LEASE_RETRY_BACKOFF
                    return
                effective = min(ttl, MAX_LEASE_TTL_SECONDS)
                deadline = started + effective
                if deadline <= now:
                    if self._lease_active:
                        self._lose_lease_locked()
                    else:
                        self._lease_epoch += 1
                        self._clear_data_plane_locked()
                    self._lease_active = False
                    self._lease_deadline = 0.0
                    self._lease_ttl = 0.0
                    self._lease_next_refresh = now + LEASE_RETRY_BACKOFF
                    return
                if not was_active:
                    self._lease_epoch += 1
                self._lease_active = True
                self._lease_deadline = deadline
                self._lease_ttl = effective
                self._lease_generation = self._generation
                self._lease_control_ok = True
                self._lease_next_refresh = started + min(
                    AUTH_REFRESH_INTERVAL,
                    max(0.05, effective * 0.5),
                )
            finally:
                self._lease_inflight = False

    @staticmethod
    def _parse_lease_response(response: object) -> float | None:
        if not isinstance(response, dict):
            return None
        if "ttl" not in response:
            return None
        return _validate_ttl(response.get("ttl"), MAX_LEASE_TTL_SECONDS)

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

    def _invalidate_account_locked(
        self,
        account: _AccountState,
        *,
        clear_credit: bool = True,
    ) -> None:
        for session_id in list(account.sessions):
            session = self._sessions.pop(session_id, None)
            if session is not None:
                session.closed = True
        account.sessions.clear()
        if clear_credit:
            account.credit = 0
        account.pending_reserve = None
        self._detach_reserve_inflight_locked(account)

    def _close_session_locked(self, session_id: int) -> None:
        session = self._sessions.pop(session_id, None)
        if session is None:
            return
        session.closed = True
        account = self._accounts.get(session.account)
        if account is not None:
            account.sessions.discard(session_id)

    def _close_sessions_for_digest_locked(self, digest: str) -> None:
        for session_id, session in list(self._sessions.items()):
            if session.digest == digest:
                self._close_session_locked(session_id)

    def _make_room_for_device_locked(self, digest: str, now: float) -> None:
        if len(self._devices) < self._max_cached_devices:
            return
        protected = set(self._authorize_inflight)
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
            self._devices.pop(key, None)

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
            if account_id != protect and self._account_evictable_locked(account, now)
        ]
        if not candidates:
            return
        candidates.sort()
        excess = len(self._accounts) - self._max_cached_accounts + 1
        for _activity, account_id in candidates[:excess]:
            self._accounts.pop(account_id, None)

    def _account_for_entry_locked(
        self,
        parsed: _ParsedDevice,
        period: str,
        now: float,
    ) -> _AccountState | None:
        account = self._accounts.get(parsed.account)
        if account is None:
            self._make_room_for_account_locked(
                protect=parsed.account,
                now=now,
            )
            account = _AccountState(
                parsed.account,
                parsed.revision,
                period,
                parsed.rate,
                parsed.max_sessions,
                now,
            )
            self._accounts[parsed.account] = account
            return account
        account.last_activity = now
        if period < account.period:
            return None
        if period > account.period:
            self._invalidate_account_locked(account, clear_credit=True)
            account.period = period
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
            self._invalidate_account_locked(account, clear_credit=True)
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

    def _entry_usable_locked(
        self,
        entry: _DeviceAuth | None,
        now: float,
        current_period: str,
    ) -> _AccountState | None:
        if entry is None or not entry.present or entry.account is None:
            return None
        if entry.deadline <= now or entry.period != current_period:
            return None
        parsed = _ParsedDevice(
            entry.account,
            entry.revision,
            entry.rate,
            entry.max_sessions,
        )
        account = self._account_for_entry_locked(parsed, entry.period, now)
        if account is None:
            return None
        if (
            account.account != entry.account
            or account.revision != entry.revision
            or account.period != entry.period
        ):
            return None
        return account

    def _session_valid_locked(
        self,
        session: _Session,
        now: float,
        current_period: str,
    ) -> bool:
        if session.closed or session.lease_epoch != self._lease_epoch:
            return False
        if now >= session.deadline:
            return False
        if session.period != current_period:
            return False
        entry = self._devices.get(session.digest)
        if (
            entry is None
            or not entry.present
            or entry.account != session.account
            or entry.revision != session.revision
            or entry.period != current_period
            or entry.deadline <= now
        ):
            return False
        account = self._accounts.get(session.account)
        if account is None:
            return False
        if account.period != current_period:
            self._invalidate_account_locked(account, clear_credit=True)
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

    def _enforce_current_period_locked(self, current_period: str) -> None:
        for account in list(self._accounts.values()):
            if account.period != current_period:
                self._invalidate_account_locked(account, clear_credit=True)

    # --- Yetki yanıtı uygulama -----------------------------------------

    def _parse_authorize_response(
        self,
        response: object,
        requested: tuple[str, ...],
        *,
        request_started: float,
        request_wall: float,
        request_period: str,
        current_period: str,
    ) -> _ParsedAuthorize | None:
        if not isinstance(response, dict):
            return None
        try:
            raw_devices = response["devices"]
            raw_ttl = response["ttl"]
            raw_period = response["period"]
        except KeyError:
            return None
        if not isinstance(raw_devices, dict):
            return None
        period = _validate_period(raw_period)
        if period is None or period != request_period or period != current_period:
            return None
        try:
            month_end = self._period_end(period, request_wall)
        except CloudStoreError:
            return None
        wall_cap = month_end - request_wall
        if wall_cap <= 0:
            return None
        ttl = _validate_ttl(raw_ttl, MAX_AUTHORIZE_TTL_SECONDS)
        if ttl is None:
            return None
        effective = min(ttl, wall_cap)
        deadline = request_started + effective
        if effective > 0:
            refresh_delay = min(
                self._auth_refresh_interval,
                max(0.05, effective * 0.5),
            )
        else:
            refresh_delay = AUTH_RETRY_BACKOFF
        next_refresh = request_started + refresh_delay
        requested_set = set(requested)
        if len(raw_devices) > len(requested_set):
            return None
        devices: dict[str, _ParsedDevice] = {}
        for digest, value in raw_devices.items():
            valid_digest = _validate_response_digest(digest)
            if valid_digest is None or valid_digest not in requested_set:
                return None
            if not isinstance(value, dict):
                return None
            try:
                raw_account = value["account"]
                raw_revision = value["revision"]
                raw_rate = value["rate"]
                raw_sessions = value["max_sessions"]
            except KeyError:
                return None
            account = _validate_response_id(raw_account)
            revision = _validate_revision(raw_revision)
            rate = _validate_rate(raw_rate)
            max_sessions = _validate_max_sessions(raw_sessions)
            if (
                account is None
                or revision is None
                or rate is None
                or max_sessions is None
            ):
                return None
            devices[valid_digest] = _ParsedDevice(
                account,
                revision,
                rate,
                max_sessions,
            )
        return _ParsedAuthorize(devices, deadline, next_refresh, period)

    def _store_present_device_locked(
        self,
        digest: str,
        parsed: _ParsedDevice,
        *,
        period: str,
        deadline: float,
        next_refresh: float,
        now: float,
        seq: int,
    ) -> None:
        old = self._devices.get(digest)
        if old is not None and seq <= old.seq:
            return
        same_period_old = old is not None and old.period == period
        floor = 0
        if same_period_old:
            assert old is not None
            floor = max(old.seen_revision, old.revision)
        known_account = self._accounts.get(parsed.account)
        if known_account is not None and known_account.period == period:
            floor = max(floor, known_account.revision)
        if parsed.revision < floor:
            self._store_stale_device_locked(
                digest,
                floor,
                period=period,
                deadline=deadline,
                next_refresh=next_refresh,
                now=now,
                seq=seq,
            )
            return
        account = self._account_for_entry_locked(parsed, period, now)
        if account is None:
            self._store_stale_device_locked(
                digest,
                max(floor, parsed.revision),
                period=period,
                deadline=deadline,
                next_refresh=next_refresh,
                now=now,
                seq=seq,
            )
            return
        close_digest_sessions = False
        if old is not None:
            if (
                not old.present
                or old.deadline <= now
                or old.period != period
                or old.account != parsed.account
                or old.revision != parsed.revision
            ):
                close_digest_sessions = True
        if account.period != period or account.revision != parsed.revision:
            close_digest_sessions = True
        if close_digest_sessions:
            self._close_sessions_for_digest_locked(digest)
        seen = max(floor, parsed.revision)
        self._make_room_for_device_locked(digest, now)
        self._devices[digest] = _DeviceAuth(
            digest,
            present=True,
            account=parsed.account,
            revision=parsed.revision,
            rate=parsed.rate,
            max_sessions=parsed.max_sessions,
            period=period,
            deadline=deadline,
            next_refresh=next_refresh,
            seen_revision=seen,
            seq=seq,
            last_used=now,
        )

    def _store_stale_device_locked(
        self,
        digest: str,
        seen: int,
        *,
        period: str,
        deadline: float,
        next_refresh: float,
        now: float,
        seq: int,
    ) -> None:
        self._make_room_for_device_locked(digest, now)
        self._devices[digest] = _DeviceAuth(
            digest,
            present=False,
            account=None,
            revision=0,
            rate=0.0,
            max_sessions=0,
            period=period,
            deadline=deadline,
            next_refresh=next_refresh,
            seen_revision=seen,
            seq=seq,
            last_used=now,
        )
        self._close_sessions_for_digest_locked(digest)

    def _store_absent_device_locked(
        self,
        digest: str,
        *,
        period: str,
        deadline: float,
        next_refresh: float,
        now: float,
        seq: int,
    ) -> None:
        old = self._devices.get(digest)
        if old is not None and seq <= old.seq:
            return
        floor = 0
        if old is not None and old.period == period:
            floor = max(old.seen_revision, old.revision)
        self._make_room_for_device_locked(digest, now)
        self._devices[digest] = _DeviceAuth(
            digest,
            present=False,
            account=None,
            revision=0,
            rate=0.0,
            max_sessions=0,
            period=period,
            deadline=deadline,
            next_refresh=next_refresh,
            seen_revision=floor,
            seq=seq,
            last_used=now,
        )
        self._close_sessions_for_digest_locked(digest)

    def _apply_authorize_response_locked(
        self,
        response: object,
        requested: tuple[str, ...],
        *,
        request_started: float,
        request_wall: float,
        request_period: str,
        lease_epoch: int,
        seq: int,
    ) -> bool:
        try:
            now = self._mono_now()
            current_period = self._period_of(self._wall_now())
        except CloudStoreError:
            return False
        if not self._lease_valid_locked(now):
            return False
        if self._lease_epoch != lease_epoch:
            return False
        parsed = self._parse_authorize_response(
            response,
            requested,
            request_started=request_started,
            request_wall=request_wall,
            request_period=request_period,
            current_period=current_period,
        )
        if parsed is None or parsed.deadline <= now:
            return False
        self._enforce_current_period_locked(current_period)
        for digest in requested:
            device = parsed.devices.get(digest)
            if device is None:
                self._store_absent_device_locked(
                    digest,
                    period=parsed.period,
                    deadline=parsed.deadline,
                    next_refresh=parsed.next_refresh,
                    now=now,
                    seq=seq,
                )
            else:
                self._store_present_device_locked(
                    digest,
                    device,
                    period=parsed.period,
                    deadline=parsed.deadline,
                    next_refresh=parsed.next_refresh,
                    now=now,
                    seq=seq,
                )
        return True

    def _record_open_auth_failure_locked(
        self,
        digest: str,
        *,
        seq: int,
        request_started: float,
        request_period: str,
    ) -> None:
        if self._auth_failure_backoff <= 0.0 or not request_period:
            return
        try:
            now = self._mono_now()
        except CloudStoreError:
            return
        old = self._devices.get(digest)
        if old is not None and seq <= old.seq:
            return
        if old is not None and old.deadline > now:
            return
        if self._lease_epoch == 0:
            return
        deadline = request_started + self._auth_failure_backoff
        if deadline <= now:
            deadline = now + self._auth_failure_backoff
        floor = (
            old.seen_revision if old is not None and old.period == request_period else 0
        )
        self._make_room_for_device_locked(digest, now)
        self._devices[digest] = _DeviceAuth(
            digest,
            present=False,
            account=None,
            revision=0,
            rate=0.0,
            max_sessions=0,
            period=request_period,
            deadline=deadline,
            next_refresh=deadline,
            seen_revision=floor,
            seq=seq,
            last_used=now,
        )

    # --- Açılışta yetki getirme ----------------------------------------

    def _claim_open_auth_budget_locked(self, now: float) -> bool:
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

    def _authorize_for_open(self, digest: str, *, force: bool = False) -> bool:
        while True:
            with self._lock:
                if self._closed:
                    return False
                try:
                    now = self._mono_now()
                    current_period = self._period_of(self._wall_now())
                except CloudStoreError:
                    return False
                if not self._lease_valid_locked(now):
                    return False
                existing = self._devices.get(digest)
                fresh_existing = (
                    existing is not None
                    and existing.deadline > now
                    and existing.period == current_period
                )
                flight = self._authorize_inflight.get(digest)
                if flight is not None:
                    if not force and fresh_existing:
                        return True
                else:
                    if not force and fresh_existing:
                        return True
                    if self._open_auth_inflight >= self._max_authorize_backlog:
                        return False
                    if not self._claim_open_auth_budget_locked(now):
                        return False
                    self._auth_seq += 1
                    seq = self._auth_seq
                    lease_epoch = self._lease_epoch
                    flight = _AuthFlight(
                        seq,
                        (digest,),
                        threading.Event(),
                        lease_epoch,
                        open_counted=True,
                    )
                    self._authorize_inflight[digest] = flight
                    self._open_auth_inflight += 1
                    break
            if not flight.event.wait(timeout=self._auth_wait_timeout):
                return False
            with self._lock:
                if not flight.ok:
                    if self._lease_active and self._lease_epoch == flight.lease_epoch:
                        self._record_open_auth_failure_locked(
                            digest,
                            seq=flight.seq,
                            request_started=flight.request_started,
                            request_period=flight.request_period,
                        )
                        self._control_error_now_locked()
                    return False
            return True
        started = 0.0
        wall = 0.0
        try:
            started = self._mono_now()
            wall = self._wall_now()
            period = self._period_of(wall)
        except CloudStoreError:
            with self._lock:
                flight.request_started = 0.0
                flight.request_period = ""
        else:
            with self._lock:
                flight.request_started = started
                flight.request_period = period
        ok = False
        final_ok = False
        response: object | None = None
        try:
            if not flight.request_period:
                return False
            try:
                response = self._transport.post(
                    "/v1/authorize",
                    {
                        "generation": self._generation,
                        "digests": [digest],
                    },
                    timeout=self._request_timeout,
                )
            except Exception:
                response = None
            if response is not None:
                with self._lock:
                    ok = self._apply_authorize_response_locked(
                        response,
                        (digest,),
                        request_started=flight.request_started,
                        request_wall=wall,
                        request_period=flight.request_period,
                        lease_epoch=lease_epoch,
                        seq=flight.seq,
                    )
        finally:
            with self._lock:
                identity = self._authorize_inflight.get(digest) is flight
                if identity:
                    self._authorize_inflight.pop(digest, None)
                self._release_open_auth_slot_locked(flight)
                final_ok = (
                    ok
                    and identity
                    and self._lease_active
                    and self._lease_epoch == lease_epoch
                    and not self._closed
                )
                flight.ok = final_ok
                if (
                    not final_ok
                    and self._lease_active
                    and self._lease_epoch == lease_epoch
                    and not self._closed
                ):
                    self._record_open_auth_failure_locked(
                        digest,
                        seq=flight.seq,
                        request_started=flight.request_started,
                        request_period=flight.request_period,
                    )
                    self._control_error_now_locked()
            flight.event.set()
        return final_ok

    # --- SessionStore API ----------------------------------------------

    def open_session(self, token: str) -> object | None:
        if not isinstance(token, str):
            return None
        if not token or len(token) > MAX_TOKEN_LENGTH:
            return None
        try:
            encoded = token.encode("ascii")
        except UnicodeEncodeError:
            return None
        digest = hashlib.sha256(encoded).hexdigest()
        forced_stale_refresh = False
        for _ in range(2):
            try:
                now = self._mono_now()
                current_period = self._period_of(self._wall_now())
            except CloudStoreError:
                return None
            action = ""
            with self._lock:
                if self._closed:
                    return None
                if not self._lease_valid_locked(now):
                    return None
                self._enforce_current_period_locked(current_period)
                entry = self._devices.get(digest)
                if entry is not None:
                    entry.last_used = now
                if (
                    entry is not None
                    and entry.deadline > now
                    and entry.period == current_period
                ):
                    if not entry.present:
                        return None
                    account = self._entry_usable_locked(
                        entry,
                        now,
                        current_period,
                    )
                    if account is None:
                        action = "stale"
                    else:
                        self._prune_expired_sessions_locked(
                            account,
                            now,
                            current_period,
                        )
                        if len(account.sessions) >= account.max_sessions:
                            return None
                        session_id = self._next_session_id
                        if session_id > _MAX_SESSION_ID:
                            return None
                        self._next_session_id += 1
                        session = _Session(
                            session_id,
                            digest,
                            account.account,
                            account.revision,
                            account.period,
                            self._lease_epoch,
                            now + self._session_lease_seconds,
                        )
                        self._sessions[session_id] = session
                        account.sessions.add(session_id)
                        account.last_activity = now
                        return session_id
                else:
                    action = "refresh"
            if action == "stale":
                if forced_stale_refresh:
                    return None
                forced_stale_refresh = True
                if not self._authorize_for_open(digest, force=True):
                    return None
                continue
            if action == "refresh":
                if not self._authorize_for_open(digest):
                    return None
                continue
            return None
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
            if not self._lease_valid_locked(now):
                return False
            session = self._sessions.get(session_id)  # type: ignore[arg-type]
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

    def _reserve_retry_ok_locked(
        self,
        account_id: str,
        flight: _ReserveFlight,
    ) -> bool:
        try:
            now = self._mono_now()
            current_period = self._period_of(self._wall_now())
        except CloudStoreError:
            return False
        if self._closed:
            return False
        if not self._lease_valid_locked(now):
            return False
        if self._lease_epoch != flight.lease_epoch:
            return False
        account = self._accounts.get(account_id)
        if account is None or account.reserve_inflight is not flight:
            return False
        if current_period != flight.period:
            self._enforce_current_period_locked(current_period)
            return False
        if account.revision != flight.revision or account.period != flight.period:
            return False
        return True

    def _apply_reserve_response_locked(
        self,
        account: _AccountState,
        flight: _ReserveFlight,
        response: object,
    ) -> bool:
        if not self._reserve_retry_ok_locked(account.account, flight):
            return False
        if not isinstance(response, dict):
            return False
        if "grants" not in response:
            return False
        grants = response.get("grants")
        if not isinstance(grants, dict):
            return False
        if set(grants.keys()) != {flight.id}:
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
    def _reserve_response_is_ordinary_denial(
        response: object,
        flight: _ReserveFlight,
    ) -> bool:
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
    def _reserve_response_control_error(
        response: object,
        flight: _ReserveFlight,
    ) -> bool:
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

    def _perform_reserve(
        self,
        account_id: str,
        flight: _ReserveFlight,
    ) -> bool:
        payload: dict[str, object] = {
            "generation": self._generation,
            "items": [
                {
                    "id": flight.id,
                    "account": flight.account,
                    "revision": flight.revision,
                    "period": flight.period,
                    "want": flight.want,
                }
            ],
        }
        response: object | None = None
        received = False
        aborted_locally = False
        for _attempt in range(self._reserve_attempts):
            with self._lock:
                if not self._reserve_retry_ok_locked(account_id, flight):
                    aborted_locally = True
                    break
            try:
                response = self._transport.post(
                    "/v1/reserve",
                    payload,
                    timeout=self._request_timeout,
                )
            except Exception:
                response = None
                continue
            received = True
            break
        success = False
        with self._lock:
            try:
                state_ok = self._reserve_retry_ok_locked(account_id, flight)
                account = self._accounts.get(account_id)
                unknown = False
                denied = False
                if received:
                    if self._reserve_response_is_ordinary_denial(
                        response,
                        flight,
                    ):
                        denied = True
                    elif self._reserve_response_control_error(response, flight):
                        unknown = True
                        if not self._closed:
                            self._control_error_now_locked()
                    else:
                        if account is not None:
                            success = self._apply_reserve_response_locked(
                                account,
                                flight,
                                response,
                            )
                        if not success and state_ok:
                            unknown = True
                            if not self._closed:
                                self._control_error_now_locked()
                elif not aborted_locally:
                    unknown = True
                    if not self._closed:
                        self._control_error_now_locked()
                if account is not None:
                    pending = account.pending_reserve
                    if success or denied:
                        if pending is not None and pending.id == flight.id:
                            account.pending_reserve = None
                    elif unknown:
                        if self._reserve_retry_ok_locked(account_id, flight):
                            if pending is not None and pending.id == flight.id:
                                keep = pending
                            else:
                                keep = _PendingReserve(
                                    flight.id,
                                    flight.account,
                                    flight.revision,
                                    flight.period,
                                    flight.lease_epoch,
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
                    elif aborted_locally:
                        if pending is not None and pending.id == flight.id:
                            account.pending_reserve = None
                    pending_after = account.pending_reserve
                    if pending_after is not None and (
                        pending_after.lease_epoch != self._lease_epoch
                        or pending_after.revision != account.revision
                        or pending_after.period != account.period
                        or pending_after.account != account.account
                    ):
                        account.pending_reserve = None
            finally:
                account = self._accounts.get(account_id)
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
        for _round in range(6):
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
                if not self._lease_valid_locked(now):
                    return None
                session = self._sessions.get(
                    session_id  # type: ignore[arg-type]
                )
                if session is None or session.closed:
                    return None
                if not self._session_valid_locked(
                    session,
                    now,
                    current_period,
                ):
                    self._close_session_locked(session.id)
                    return None
                if size == 0:
                    session.deadline = now + self._session_lease_seconds
                    account = self._accounts.get(session.account)
                    if account is not None:
                        account.last_activity = now
                    return 0.0
                account = self._accounts.get(session.account)
                if account is None:
                    self._close_session_locked(session.id)
                    return None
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
                            pending.lease_epoch != self._lease_epoch
                            or pending.revision != account.revision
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
                            self._lease_epoch,
                            want,
                        )
                        account.reserve_inflight = flight
                        account.last_activity = now
                        own_flight = flight
                else:
                    charge = True
            if charge:
                with self._lock:
                    session = self._sessions.get(
                        session_id  # type: ignore[arg-type]
                    )
                    if session is None or session.closed:
                        return None
                    try:
                        now_after = self._mono_now()
                        period_after = self._period_of(self._wall_now())
                    except CloudStoreError:
                        return None
                    if not self._lease_valid_locked(now_after):
                        return None
                    if session.period != period_after or not self._session_valid_locked(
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
                success = self._perform_reserve(
                    own_flight.account,
                    own_flight,
                )
                if not success:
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

    def _auth_batch_failure_locked(
        self,
        batch: tuple[str, ...],
        *,
        seq: int,
        lease_epoch: int,
    ) -> None:
        try:
            now = self._mono_now()
        except CloudStoreError:
            return
        if not self._lease_active or self._lease_epoch != lease_epoch:
            return
        for digest in batch:
            entry = self._devices.get(digest)
            if entry is not None and entry.seq <= seq:
                entry.next_refresh = max(
                    entry.next_refresh,
                    now + AUTH_RETRY_BACKOFF,
                )

    def _close_expired_auth_sessions_locked(
        self,
        now: float,
        current_period: str,
    ) -> None:
        for session in list(self._sessions.values()):
            if not self._session_valid_locked(
                session,
                now,
                current_period,
            ):
                self._close_session_locked(session.id)

    def _active_digests_locked(self) -> set[str]:
        digests: set[str] = set()
        for session in self._sessions.values():
            if not session.closed:
                digests.add(session.digest)
        return digests

    def _prune_caches_locked(
        self,
        now: float,
        current_period: str | None,
    ) -> None:
        if current_period is not None:
            self._enforce_current_period_locked(current_period)
        protected_digests = set(self._authorize_inflight)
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
                self._devices.pop(digest, None)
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

    def _apply_probe_response_locked(
        self,
        response: object,
        *,
        request_started: float,
        request_wall: float,
        request_period: str,
        lease_epoch: int,
        generation: str,
        probe_epoch: int,
    ) -> bool:
        try:
            now = self._mono_now()
            current_period = self._period_of(self._wall_now())
        except CloudStoreError:
            return False
        if self._closed:
            return False
        if self._probe_epoch != probe_epoch:
            return False
        if not self._lease_valid_locked(now):
            return False
        if self._lease_epoch != lease_epoch:
            return False
        if self._lease_generation != generation or self._generation != generation:
            return False
        parsed = self._parse_authorize_response(
            response,
            (PROBE_DIGEST,),
            request_started=request_started,
            request_wall=request_wall,
            request_period=request_period,
            current_period=current_period,
        )
        if parsed is None or parsed.deadline <= now:
            return False
        # Probe yalnızca yetki/D1 yolunu kanıtlar; sentetik özet için cihaz,
        # hesap veya kota durumu oluşturmaz.
        self._probe_ok = True
        self._probe_deadline = parsed.deadline
        self._probe_next_refresh = parsed.next_refresh
        self._probe_period = parsed.period
        self._probe_generation = generation
        self._probe_lease_epoch = lease_epoch
        return True

    def _run_authorization_probe(self, *, force: bool) -> None:
        with self._lock:
            if self._closed or self._probe_inflight:
                return
            try:
                now = self._mono_now()
                current_period = self._period_of(self._wall_now())
            except CloudStoreError:
                self._clear_probe_locked()
                return
            if not self._lease_valid_locked(now):
                return
            due = (
                force
                or not self._probe_ok
                or now >= self._probe_next_refresh
                or now >= self._probe_deadline
                or self._probe_period != current_period
            )
            if not due:
                return
            lease_epoch = self._lease_epoch
            generation = self._generation
            self._probe_epoch += 1
            probe_epoch = self._probe_epoch
            self._probe_inflight = True
        started = 0.0
        wall = 0.0
        period = ""
        failed = False
        response: object | None = None
        try:
            try:
                started = self._mono_now()
                wall = self._wall_now()
                period = self._period_of(wall)
            except CloudStoreError:
                failed = True
            if not failed:
                try:
                    response = self._transport.post(
                        "/v1/authorize",
                        {
                            "generation": generation,
                            "digests": [PROBE_DIGEST],
                        },
                        timeout=self._request_timeout,
                    )
                except Exception:
                    failed = True
        finally:
            with self._lock:
                current_attempt = self._probe_epoch == probe_epoch and not self._closed
                try:
                    if not current_attempt:
                        pass
                    elif failed:
                        try:
                            fail_now = self._mono_now()
                        except CloudStoreError:
                            self._clear_probe_locked()
                        else:
                            if (
                                self._lease_active
                                and self._lease_epoch == lease_epoch
                                and self._lease_generation == generation
                            ):
                                self._probe_failure_locked(fail_now)
                            else:
                                self._clear_probe_locked()
                    else:
                        ok = self._apply_probe_response_locked(
                            response,
                            request_started=started,
                            request_wall=wall,
                            request_period=period,
                            lease_epoch=lease_epoch,
                            generation=generation,
                            probe_epoch=probe_epoch,
                        )
                        if not ok and self._probe_epoch == probe_epoch:
                            try:
                                fail_now = self._mono_now()
                            except CloudStoreError:
                                self._clear_probe_locked()
                            else:
                                if (
                                    self._lease_active
                                    and self._lease_epoch == lease_epoch
                                    and self._lease_generation == generation
                                ):
                                    self._probe_failure_locked(fail_now)
                finally:
                    if current_attempt:
                        self._probe_inflight = False

    def is_ready(self) -> bool:
        """Ağ G/Ç'si yapmadan kilitli anlık görüntüyle hazır olma durumu."""

        if not self._lock.acquire(blocking=False):
            return False
        try:
            if self._closed:
                return False
            if not self._lease_control_ok:
                return False
            if self._lease_generation != self._generation:
                return False
            if not self._probe_ok:
                return False
            if self._probe_generation != self._generation:
                return False
            if self._probe_period is None:
                return False
            try:
                now = self._mono_now()
                current_period = self._period_of(self._wall_now())
            except CloudStoreError:
                return False
            if not self._lease_active or now >= self._lease_deadline:
                return False
            if now >= self._probe_deadline:
                return False
            if self._probe_period != current_period:
                return False
            if self._probe_lease_epoch != self._lease_epoch:
                return False
            return True
        finally:
            self._lock.release()

    def maintenance_once(self, *, force: bool = False) -> None:
        self._refresh_lease(force=force)
        self._run_authorization_probe(force=force)
        attempted: set[str] = set()
        while True:
            with self._lock:
                if self._closed:
                    return
                try:
                    now = self._mono_now()
                    current_period = self._period_of(self._wall_now())
                except CloudStoreError:
                    break
                if not self._lease_valid_locked(now):
                    break
                self._enforce_current_period_locked(current_period)
                self._close_expired_auth_sessions_locked(
                    now,
                    current_period,
                )
                active = self._active_digests_locked()
                due: list[str] = []
                for digest in active:
                    if digest in attempted or digest in self._authorize_inflight:
                        continue
                    entry = self._devices.get(digest)
                    if entry is None:
                        continue
                    if (
                        force
                        or entry.period != current_period
                        or now >= entry.next_refresh
                    ):
                        due.append(digest)
                if not due:
                    break
                due.sort()
                batch = tuple(due[:MAX_AUTHORIZE_BATCH])
                self._auth_seq += 1
                seq = self._auth_seq
                lease_epoch = self._lease_epoch
                flight = _AuthFlight(
                    seq,
                    batch,
                    threading.Event(),
                    lease_epoch,
                )
                for digest in batch:
                    self._authorize_inflight[digest] = flight
                attempted.update(batch)
            try:
                request_started = self._mono_now()
                request_wall = self._wall_now()
                request_period = self._period_of(request_wall)
            except CloudStoreError:
                with self._lock:
                    for digest in batch:
                        if self._authorize_inflight.get(digest) is flight:
                            self._authorize_inflight.pop(digest, None)
                    self._auth_batch_failure_locked(
                        batch,
                        seq=seq,
                        lease_epoch=lease_epoch,
                    )
                    self._control_error_now_locked()
                    flight.ok = False
                flight.event.set()
                continue
            with self._lock:
                flight.request_started = request_started
                flight.request_period = request_period
            ok = False
            try:
                try:
                    response = self._transport.post(
                        "/v1/authorize",
                        {
                            "generation": self._generation,
                            "digests": list(batch),
                        },
                        timeout=self._request_timeout,
                    )
                except Exception:
                    response = None
                if response is not None:
                    with self._lock:
                        ok = self._apply_authorize_response_locked(
                            response,
                            batch,
                            request_started=request_started,
                            request_wall=request_wall,
                            request_period=request_period,
                            lease_epoch=lease_epoch,
                            seq=seq,
                        )
                        if not ok:
                            self._auth_batch_failure_locked(
                                batch,
                                seq=seq,
                                lease_epoch=lease_epoch,
                            )
                            self._control_error_now_locked()
                else:
                    with self._lock:
                        self._auth_batch_failure_locked(
                            batch,
                            seq=seq,
                            lease_epoch=lease_epoch,
                        )
                        self._control_error_now_locked()
            finally:
                with self._lock:
                    had_identity = False
                    for digest in batch:
                        if self._authorize_inflight.get(digest) is flight:
                            self._authorize_inflight.pop(digest, None)
                            had_identity = True
                    flight.ok = (
                        ok
                        and had_identity
                        and self._lease_active
                        and self._lease_epoch == lease_epoch
                        and not self._closed
                    )
                flight.event.set()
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
