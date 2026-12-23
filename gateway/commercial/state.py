"""Control-plane state cache, per-account quota ledger and usage reporter.

``StateStore`` polls ``GET {HYAENA_NODE_URL}/v1/node/state`` every 60 seconds
with ``Authorization: Bearer <NODE_KEY>`` and flushes locally accumulated byte
counters to ``POST /v1/node/usage`` in idempotent batches. Responses are parsed
strictly, snapshots are version-monotonic and a failed poll keeps the last good
snapshot. The node key and URL are never logged.
"""

from __future__ import annotations

import asyncio
import contextlib
import http.client
import json
import math
import os
import re
import ssl
import tempfile
import time
import uuid
from collections.abc import Awaitable, Callable, Mapping
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from urllib.parse import urlsplit

from .auth import Claims, parse_json_object

FREE_QUOTA_BYTES = 10 * 1024**3
PREMIUM_QUOTA_BYTES: None = None
# The Worker rejects items above 2^53-1 and batches above 500 items.
MAX_USAGE_BYTES = 2**53 - 1
MAX_BATCH_ITEMS = 500
MAX_STATE_BYTES = 4 * 1024 * 1024
MAX_STATE_FILE_BYTES = 16 * 1024 * 1024
MAX_ENTRIES = 100_000
# Version 3 added the acknowledged-total counter next to the snapshot floor and
# the batch creation timestamp; version 1 and 2 files still load.
STATE_FILE_VERSION = 3
# The Worker deduplicates usage batches for 24 hours. Retrying an older batch
# could apply the same bytes twice, so a stale batch is retired: its bytes stay
# pending and are resent under a fresh batch id.
BATCH_MAX_AGE = 24 * 60 * 60.0
DEFAULT_POLL_INTERVAL = 60.0
DEFAULT_USAGE_INTERVAL = 60.0
DEFAULT_TIMEOUT = 10.0
DEFAULT_RETRY_BASE = 1.0
DEFAULT_RETRY_MAX = 60.0
DEFAULT_SHUTDOWN_TIMEOUT = 2.0
STATE_PATH = "/v1/node/state"
USAGE_PATH = "/v1/node/usage"

_ACCT_RE = re.compile(r"^acct_[0-9a-f]{16}$")
_DEV_RE = re.compile(r"^dev_[0-9a-f]{16}$")
_PERIOD_RE = re.compile(r"^[0-9]{4}-(0[1-9]|1[0-2])$")
_PLANS = frozenset({"free", "premium"})

# The injected transport signature: (method, url, headers, body) -> (status, body)
Request = Callable[
    [str, str, Mapping[str, str], bytes | None],
    Awaitable[tuple[int, bytes]],
]


class Decision(Enum):
    """Outcome of a new-connection policy check."""

    ALLOW = "allow"
    UNAUTHORIZED = "unauthorized"
    QUOTA = "quota"


@dataclass(frozen=True)
class AccountEntry:
    plan: str
    quota_bytes: int | None
    valid_until: int | None
    active: bool


@dataclass(frozen=True)
class DeviceEntry:
    acct: str
    revoked: bool


@dataclass(frozen=True)
class Snapshot:
    version: int
    generated_at: int
    accounts: Mapping[str, AccountEntry] = field(default_factory=dict)
    usage: Mapping[str, tuple[str, int]] = field(default_factory=dict)
    devices: Mapping[str, DeviceEntry] = field(default_factory=dict)


@dataclass(frozen=True)
class AccountPolicy:
    plan: str
    quota_bytes: int | None
    active: bool
    source: str


def validate_node_url(value: str) -> str:
    """Validate the control-plane origin (HTTPS, or loopback HTTP for tests)."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("node URL must be an http(s) origin")
    if any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in value):
        raise ValueError("node URL must be an http(s) origin")
    parts = urlsplit(value)
    if parts.scheme not in {"https", "http"} or not parts.hostname:
        raise ValueError("node URL must be an http(s) origin")
    if parts.username is not None or parts.password is not None:
        raise ValueError("node URL must not contain credentials")
    if parts.query or parts.fragment or parts.path not in {"", "/"}:
        raise ValueError("node URL must be an origin without path")
    try:
        port = parts.port
    except ValueError:
        raise ValueError("node URL has an invalid port") from None
    if port is not None and not 1 <= port <= 65535:
        raise ValueError("node URL has an invalid port")
    if parts.scheme == "http" and parts.hostname not in {"127.0.0.1", "::1", "localhost"}:
        raise ValueError("http node URL is only allowed for loopback tests")
    host = parts.hostname
    if ":" in host:
        host = f"[{host}]"
    return f"{parts.scheme}://{host}" + (f":{port}" if port is not None else "")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_period(value: object) -> str:
    if not isinstance(value, str) or not _PERIOD_RE.fullmatch(value):
        raise ValueError("invalid usage period")
    return value


def _validate_acct(value: object) -> str:
    if not isinstance(value, str) or not _ACCT_RE.fullmatch(value):
        raise ValueError("invalid account id")
    return value


def _validate_dev(value: object) -> str:
    if not isinstance(value, str) or not _DEV_RE.fullmatch(value):
        raise ValueError("invalid device id")
    return value


def _counter_entries(counters: Mapping[tuple[str, str], int]) -> list[dict[str, object]]:
    return [
        {
            "account": acct,
            "period": period,
            "bytes": min(count, MAX_USAGE_BYTES),
        }
        for (acct, period), count in sorted(counters.items())
        if count > 0
    ]


def _parse_counter_item(item: object) -> tuple[tuple[str, str], int] | None:
    """Parse one persisted counter; positive counts saturate at the maximum."""
    if not isinstance(item, dict) or set(item) != {"account", "period", "bytes"}:
        return None
    try:
        acct = _validate_acct(item["account"])
        period = _validate_period(item["period"])
    except ValueError:
        return None
    count = item["bytes"]
    if not _is_int(count) or count <= 0:
        return None
    return (acct, period), min(count, MAX_USAGE_BYTES)


def _parse_counter_list(
    raw: object, *, skip_invalid: bool = False
) -> dict[tuple[str, str], int] | None:
    """Parse a persisted ``[{account,period,bytes}]`` list.

    ``None`` means the value is unusable as a whole (not a list, or longer
    than ``MAX_ENTRIES``). A malformed entry makes the list unusable unless
    ``skip_invalid`` is set, in which case it is skipped so one bad counter
    cannot discard the valid ones. Per-key totals saturate at
    ``MAX_USAGE_BYTES``.
    """
    if not isinstance(raw, list) or len(raw) > MAX_ENTRIES:
        return None
    counters: dict[tuple[str, str], int] = {}
    for item in raw:
        parsed = _parse_counter_item(item)
        if parsed is None:
            if not skip_invalid:
                return None
            continue
        key, count = parsed
        counters[key] = min(counters.get(key, 0) + count, MAX_USAGE_BYTES)
    return counters


def _parse_snapshot(data: bytes) -> Snapshot:
    if not isinstance(data, bytes) or len(data) > MAX_STATE_BYTES:
        raise ValueError("state response is too large")
    document = parse_json_object(data, label="state response")
    if set(document) != {"version", "generated_at", "accounts", "usage", "devices"}:
        raise ValueError("state response has unexpected fields")
    version = document["version"]
    generated_at = document["generated_at"]
    if not _is_int(version) or version < 0:
        raise ValueError("invalid state version")
    if not _is_int(generated_at) or generated_at < 0:
        raise ValueError("invalid state timestamp")
    raw_accounts = document["accounts"]
    raw_usage = document["usage"]
    raw_devices = document["devices"]
    if not all(isinstance(item, dict) for item in (raw_accounts, raw_usage, raw_devices)):
        raise ValueError("invalid state collections")
    if max(len(raw_accounts), len(raw_usage), len(raw_devices)) > MAX_ENTRIES:
        raise ValueError("state response is too large")
    accounts: dict[str, AccountEntry] = {}
    for acct, entry in raw_accounts.items():
        _validate_acct(acct)
        if not isinstance(entry, dict) or set(entry) != {
            "plan",
            "quota_bytes",
            "valid_until",
            "active",
        }:
            raise ValueError("invalid account entry")
        plan = entry["plan"]
        quota = entry["quota_bytes"]
        valid_until = entry["valid_until"]
        active = entry["active"]
        if not isinstance(plan, str) or plan not in _PLANS:
            raise ValueError("invalid account plan")
        if quota is not None and (
            not _is_int(quota) or not 0 <= quota <= MAX_USAGE_BYTES
        ):
            raise ValueError("invalid account quota")
        if valid_until is not None and (
            not _is_int(valid_until) or valid_until < 0
        ):
            raise ValueError("invalid account validity")
        if not isinstance(active, bool):
            raise ValueError("invalid account active flag")
        accounts[acct] = AccountEntry(
            plan=plan, quota_bytes=quota, valid_until=valid_until, active=active
        )
    usage: dict[str, tuple[str, int]] = {}
    for acct, entry in raw_usage.items():
        _validate_acct(acct)
        if not isinstance(entry, dict) or set(entry) != {"period", "bytes"}:
            raise ValueError("invalid usage entry")
        period = _validate_period(entry["period"])
        count = entry["bytes"]
        if not _is_int(count) or not 0 <= count <= MAX_USAGE_BYTES:
            raise ValueError("invalid usage bytes")
        usage[acct] = (period, count)
    devices: dict[str, DeviceEntry] = {}
    for dev, entry in raw_devices.items():
        _validate_dev(dev)
        if not isinstance(entry, dict) or set(entry) != {"acct", "revoked"}:
            raise ValueError("invalid device entry")
        acct = _validate_acct(entry["acct"])
        revoked = entry["revoked"]
        if not isinstance(revoked, bool):
            raise ValueError("invalid device revocation flag")
        devices[dev] = DeviceEntry(acct=acct, revoked=revoked)
    return Snapshot(
        version=version,
        generated_at=generated_at,
        accounts=accounts,
        usage=usage,
        devices=devices,
    )


def _snapshot_document(snapshot: Snapshot) -> dict[str, object]:
    return {
        "version": snapshot.version,
        "generated_at": snapshot.generated_at,
        "accounts": {
            acct: {
                "plan": entry.plan,
                "quota_bytes": entry.quota_bytes,
                "valid_until": entry.valid_until,
                "active": entry.active,
            }
            for acct, entry in snapshot.accounts.items()
        },
        "usage": {
            acct: {"period": period, "bytes": count}
            for acct, (period, count) in snapshot.usage.items()
        },
        "devices": {
            dev: {"acct": entry.acct, "revoked": entry.revoked}
            for dev, entry in snapshot.devices.items()
        },
    }


class StateStore:
    """Version-monotonic control-plane cache plus local quota ledger."""

    def __init__(
        self,
        node_url: str,
        node_key: str,
        *,
        state_file: str | Path | None = None,
        poll_interval: float = DEFAULT_POLL_INTERVAL,
        usage_interval: float = DEFAULT_USAGE_INTERVAL,
        timeout: float = DEFAULT_TIMEOUT,
        retry_base: float = DEFAULT_RETRY_BASE,
        retry_max: float = DEFAULT_RETRY_MAX,
        clock: Callable[[], float] = time.time,
        request: Request | None = None,
    ) -> None:
        self._origin = validate_node_url(node_url)
        if not isinstance(node_key, str) or not node_key:
            raise ValueError("node key is required")
        if poll_interval <= 0 or usage_interval <= 0 or timeout <= 0:
            raise ValueError("intervals and timeout must be positive")
        if retry_base <= 0 or retry_max < retry_base:
            raise ValueError("invalid retry policy")
        self._node_key = node_key
        self._state_file = Path(state_file) if state_file is not None else None
        self.poll_interval = float(poll_interval)
        self.usage_interval = float(usage_interval)
        self.timeout = float(timeout)
        self.retry_base = float(retry_base)
        self.retry_max = float(retry_max)
        self._clock = clock
        self._request = request if request is not None else self._default_request
        self._snapshot: Snapshot | None = None
        # Highest usage ever seen in a snapshot (the control-plane floor).
        self._reported: dict[tuple[str, str], int] = {}
        # Bytes from successfully acknowledged batches, cumulative per period.
        self._acked: dict[tuple[str, str], int] = {}
        self._pending: dict[tuple[str, str], int] = {}
        # (batch id, items, creation timestamp from the injected clock)
        self._batch: tuple[str, dict[tuple[str, str], int], float] | None = None
        # Keys the control plane permanently rejected (HTTP 400). The bytes stay
        # in ``_pending`` (quota stays conservative) but are not resent forever.
        self._unsendable: set[tuple[str, str]] = set()
        self._tasks: list[asyncio.Task] = []
        self._started = False
        self._stopped = False
        self._ssl_context = ssl.create_default_context()

    # ------------------------------------------------------------------ HTTP

    def _request_sync(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
    ) -> tuple[int, bytes]:
        parts = urlsplit(url)
        if parts.scheme == "https":
            connection: http.client.HTTPConnection = http.client.HTTPSConnection(
                parts.hostname or "",
                parts.port,
                timeout=self.timeout,
                context=self._ssl_context,
            )
        else:
            connection = http.client.HTTPConnection(
                parts.hostname or "", parts.port, timeout=self.timeout
            )
        try:
            target = parts.path or "/"
            if parts.query:
                target += "?" + parts.query
            connection.request(method, target, body=body, headers=dict(headers))
            response = connection.getresponse()
            data = response.read(MAX_STATE_BYTES + 1)
            return response.status, data
        finally:
            connection.close()

    async def _default_request(
        self,
        method: str,
        url: str,
        headers: Mapping[str, str],
        body: bytes | None,
    ) -> tuple[int, bytes]:
        return await asyncio.to_thread(self._request_sync, method, url, headers, body)

    async def _call(self, method: str, path: str, body: bytes | None = None) -> tuple[int, bytes]:
        headers = {
            "Authorization": f"Bearer {self._node_key}",
            "Accept": "application/json",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        try:
            result = await asyncio.wait_for(
                self._request(method, self._origin + path, headers, body),
                timeout=self.timeout,
            )
        except asyncio.CancelledError:
            raise
        except Exception:
            return 0, b""
        if (
            not isinstance(result, tuple)
            or len(result) != 2
            or not _is_int(result[0])
            or not isinstance(result[1], bytes)
        ):
            return 0, b""
        return result

    # ----------------------------------------------------------------- state

    @property
    def version(self) -> int | None:
        return None if self._snapshot is None else self._snapshot.version

    @property
    def snapshot(self) -> Snapshot | None:
        return self._snapshot

    def current_period(self, now: int | float | None = None) -> str:
        timestamp = self._clock() if now is None else now
        if isinstance(timestamp, bool) or not isinstance(timestamp, (int, float)) or not math.isfinite(timestamp):
            raise ValueError("invalid timestamp")
        return time.strftime("%Y-%m", time.gmtime(int(timestamp)))

    def _apply_snapshot(self, snapshot: Snapshot, *, persist: bool = True) -> bool:
        # Usage is merged even for an equal (or older) version: account_usage
        # writes do not bump state_version, so the version gate alone would
        # keep the quota ledger stale. Usage is monotonic, so max never lowers.
        newer = self._snapshot is None or snapshot.version > self._snapshot.version
        if newer:
            self._snapshot = snapshot
        merged = False
        for acct, (period, count) in snapshot.usage.items():
            key = (acct, period)
            if count > self._reported.get(key, 0):
                self._reported[key] = count
                merged = True
        self._prune_ledger()
        if persist and (newer or merged):
            self._persist()
        return newer

    def _prune_ledger(self) -> None:
        """Keep pending+reported+acked bounded; old periods are no longer needed."""
        total = len(self._pending) + len(self._reported) + len(self._acked)
        if total <= MAX_ENTRIES:
            return
        current = self.current_period()
        removable = sorted(
            {
                key
                for key in (*self._reported, *self._acked)
                if key[1] < current and key not in self._pending
            },
            key=lambda key: (key[1], key[0]),
        )
        for key in removable:
            if total <= MAX_ENTRIES:
                break
            if key in self._reported:
                del self._reported[key]
                total -= 1
            if key in self._acked:
                del self._acked[key]
                total -= 1

    async def poll_state_once(self) -> bool:
        """Fetch one snapshot; keep the previous state on any failure."""
        status, body = await self._call("GET", STATE_PATH)
        if status != 200 or len(body) > MAX_STATE_BYTES:
            return False
        try:
            snapshot = _parse_snapshot(body)
        except ValueError:
            return False
        return self._apply_snapshot(snapshot)

    # ---------------------------------------------------------------- ledger

    def used(self, acct: str, period: str) -> int:
        """Usage estimate that never double-counts an in-flight batch.

        The snapshot already contains every byte the Worker applied, including
        an applied-but-unacked batch whose response was lost, so the bytes of
        the active batch are max-merged with the snapshot floor and the
        acknowledged total instead of being added again. Bytes not yet sent in
        any batch cannot be in the snapshot and are always added.
        """
        _validate_acct(acct)
        _validate_period(period)
        key = (acct, period)
        inflight = self._batch[1].get(key, 0) if self._batch is not None else 0
        fresh = self._pending.get(key, 0) - inflight
        return (
            max(
                self._reported.get(key, 0),
                self._acked.get(key, 0) + inflight,
            )
            + fresh
        )

    def remaining(self, acct: str, period: str, plan: str) -> int | None:
        if plan == "premium":
            return None
        if plan != "free":
            raise ValueError("invalid plan")
        return max(0, FREE_QUOTA_BYTES - self.used(acct, period))

    def charge_delta(self, acct: str, period: str, count: int) -> None:
        """Add forwarded bytes to the local unsent ledger."""
        _validate_acct(acct)
        _validate_period(period)
        if not _is_int(count) or not 0 <= count <= MAX_USAGE_BYTES:
            raise ValueError("invalid byte count")
        if count == 0:
            return
        key = (acct, period)
        total = self._pending.get(key, 0) + count
        if total > MAX_USAGE_BYTES:
            raise ValueError("byte count overflow")
        self._pending[key] = total

    def quota_exceeded(
        self, acct: str, period: str, plan: str | None = None
    ) -> bool:
        if plan is None:
            plan = self.effective_plan(acct, "free")
        if plan == "premium":
            return False
        if plan != "free":
            raise ValueError("invalid plan")
        return self.used(acct, period) >= FREE_QUOTA_BYTES

    def effective_plan(
        self, acct: str, fallback: str, now: int | float | None = None
    ) -> str:
        """Plan from the snapshot (expired premium ⇒ free) or the token claim."""
        _validate_acct(acct)
        if fallback not in _PLANS:
            raise ValueError("invalid plan")
        if self._snapshot is not None and acct in self._snapshot.accounts:
            entry = self._snapshot.accounts[acct]
            if entry.plan == "premium":
                timestamp = self._clock() if now is None else now
                if entry.valid_until is not None and entry.valid_until <= timestamp:
                    return "free"
            return entry.plan
        return fallback

    def account_policy(self, acct: str, claims: Claims) -> AccountPolicy:
        _validate_acct(acct)
        if not isinstance(claims, Claims):
            raise ValueError("invalid claims")
        plan = self.effective_plan(acct, claims.plan)
        quota = FREE_QUOTA_BYTES if plan == "free" else PREMIUM_QUOTA_BYTES
        if self._snapshot is not None and acct in self._snapshot.accounts:
            return AccountPolicy(
                plan=plan,
                quota_bytes=quota,
                active=self._snapshot.accounts[acct].active,
                source="state",
            )
        return AccountPolicy(
            plan=plan,
            quota_bytes=quota,
            active=True,
            source="token",
        )

    def account_inactive(self, acct: str) -> bool:
        _validate_acct(acct)
        if self._snapshot is None:
            return False
        entry = self._snapshot.accounts.get(acct)
        return entry is not None and not entry.active

    def device_revoked(self, dev: str) -> bool:
        _validate_dev(dev)
        if self._snapshot is None:
            return False
        entry = self._snapshot.devices.get(dev)
        return entry is not None and entry.revoked

    def allow_new(self, acct: str, dev: str, plan: str) -> Decision:
        """Authorize a new tunnel: revocation/inactive first, then free quota."""
        if self.device_revoked(dev) or self.account_inactive(acct):
            return Decision.UNAUTHORIZED
        effective = self.effective_plan(acct, plan)
        if self.quota_exceeded(acct, self.current_period(), effective):
            return Decision.QUOTA
        return Decision.ALLOW

    # ----------------------------------------------------------------- usage

    async def flush_usage_once(self) -> bool:
        """Send one pending batch; retry the same batch id until it succeeds.

        At most ``MAX_BATCH_ITEMS`` counters go into one POST (the Worker limit).
        The batch is persisted before it is sent, so a crash after the Worker
        applied it but before the response resends the same id (idempotent).
        A batch older than the Worker's 24-hour idempotency window is retired
        instead: the bytes stay pending and go out under a fresh id, which may
        over-count but never loses bytes or wedges the queue.
        """
        if not self._pending and self._batch is None:
            return True
        if self._batch is not None and self._clock() - self._batch[2] > BATCH_MAX_AGE:
            self._batch = None
            self._persist()
        if self._batch is None:
            items = {
                key: count
                for key, count in sorted(self._pending.items())
                if count > 0 and key not in self._unsendable
            }
            if not items:
                return True
            chunk = dict(list(items.items())[:MAX_BATCH_ITEMS])
            self._batch = (str(uuid.uuid4()), chunk, float(self._clock()))
            self._persist()
        batch_id, items, _created_at = self._batch
        payload = {
            "batch_id": batch_id,
            "items": [
                {"account": acct, "period": period, "bytes": count}
                for (acct, period), count in sorted(items.items())
            ],
        }
        body = json.dumps(payload, separators=(",", ":")).encode("ascii")
        status, response = await self._call("POST", USAGE_PATH, body)
        if status == 400:
            # Permanent validation failure: keep the bytes in the local ledger
            # (quota stays conservative) but stop resending them so other
            # accounts can still be reported. Retried once per process restart.
            self._unsendable.update(items)
            self._batch = None
            self._persist()
            return False
        if status != 200 or len(response) > MAX_STATE_BYTES:
            return False
        try:
            document = parse_json_object(response, label="usage response")
        except ValueError:
            return False
        if set(document) != {"ok"} or document["ok"] is not True:
            return False
        for key, sent in items.items():
            current = self._pending.get(key, 0)
            left = current - sent
            if left > 0:
                self._pending[key] = left
            else:
                self._pending.pop(key, None)
            self._acked[key] = self._acked.get(key, 0) + sent
        self._batch = None
        self._persist()
        return True

    def pending_bytes(self, acct: str, period: str) -> int:
        _validate_acct(acct)
        _validate_period(period)
        return self._pending.get((acct, period), 0)

    def reported_bytes(self, acct: str, period: str) -> int:
        """Bytes the control plane is known to have counted, snapshot or ack."""
        _validate_acct(acct)
        _validate_period(period)
        key = (acct, period)
        return max(self._reported.get(key, 0), self._acked.get(key, 0))

    # ------------------------------------------------------------ lifecycle

    async def start(self) -> None:
        """Load the cache and start polling; safe to call repeatedly."""
        if self._started or self._stopped:
            return
        self._started = True
        self._load_state_file()
        self._tasks = [
            asyncio.create_task(self._state_loop()),
            asyncio.create_task(self._usage_loop()),
        ]

    async def stop(self) -> None:
        """Cancel background work, attempt one bounded usage flush, persist."""
        self._stopped = True
        tasks, self._tasks = self._tasks, []
        for task in tasks:
            task.cancel()
        if tasks:
            await asyncio.gather(*tasks, return_exceptions=True)
        if self._pending or self._batch:
            with contextlib.suppress(asyncio.TimeoutError):
                await asyncio.wait_for(
                    self.flush_usage_once(),
                    timeout=min(self.timeout, DEFAULT_SHUTDOWN_TIMEOUT),
                )
        self._persist()

    async def _state_loop(self) -> None:
        while not self._stopped:
            await self.poll_state_once()
            await asyncio.sleep(self.poll_interval)

    async def _usage_loop(self) -> None:
        while not self._stopped:
            await asyncio.sleep(self.usage_interval)
            delay = self.retry_base
            while not self._stopped and (self._pending or self._batch):
                if await self.flush_usage_once():
                    break
                await asyncio.sleep(delay)
                delay = min(delay * 2, self.retry_max)

    # ------------------------------------------------------------ persistence

    def _persist(self) -> None:
        path = self._state_file
        if path is None:
            return
        document = {
            "version": STATE_FILE_VERSION,
            "snapshot": (
                _snapshot_document(self._snapshot)
                if self._snapshot is not None
                else None
            ),
            "pending": _counter_entries(self._pending),
            "reported": _counter_entries(self._reported),
            "acked": _counter_entries(self._acked),
            "batch": (
                None
                if self._batch is None
                else {
                    "id": self._batch[0],
                    "items": _counter_entries(self._batch[1]),
                    "created_at": self._batch[2],
                }
            ),
        }
        data = json.dumps(document, separators=(",", ":")).encode("ascii")
        temporary: str | None = None
        try:
            path.parent.mkdir(parents=True, exist_ok=True)
            descriptor, temporary = tempfile.mkstemp(
                prefix=path.name + ".", dir=str(path.parent)
            )
            with os.fdopen(descriptor, "wb") as handle:
                handle.write(data)
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o600)
            os.replace(temporary, path)
            temporary = None
        except OSError:
            pass
        finally:
            if temporary is not None:
                with contextlib.suppress(OSError):
                    os.unlink(temporary)

    def _load_state_file(self) -> None:
        path = self._state_file
        if path is None:
            return
        try:
            with path.open("rb") as handle:
                data = handle.read(MAX_STATE_FILE_BYTES + 1)
        except OSError:
            return
        if len(data) > MAX_STATE_FILE_BYTES:
            # The read is bounded; an oversized document is rejected instead
            # of trusting a truncated parse.
            return
        try:
            document = parse_json_object(data, label="state cache")
        except ValueError:
            return
        version = document.get("version")
        if not _is_int(version):
            return
        if version == 1:
            raw_reported: object = []
            raw_acked: object = []
            raw_batch: object = None
        elif version == 2:
            # Version 2 mixed the snapshot floor with acknowledged bytes in
            # ``reported``; it becomes the floor and the next snapshot
            # reconciles it. Its batch has no timestamp, so treat it as fresh
            # and start the 24-hour window at load time.
            raw_reported = document.get("reported")
            raw_acked = []
            raw_batch = document.get("batch")
        elif version == STATE_FILE_VERSION:
            raw_reported = document.get("reported")
            raw_acked = document.get("acked")
            raw_batch = document.get("batch")
        else:
            return

        # Components load independently: one corrupt counter list or batch
        # must never discard the rest of the ledger, because forgetting
        # pending bytes would lift the quota until the next snapshot.
        pending = _parse_counter_list(document.get("pending"), skip_invalid=True)
        if pending is not None:
            for key, count in pending.items():
                self._pending[key] = max(self._pending.get(key, 0), count)
        reported = _parse_counter_list(raw_reported, skip_invalid=True)
        if reported is not None:
            for key, count in reported.items():
                if count > self._reported.get(key, 0):
                    self._reported[key] = count
        acked = _parse_counter_list(raw_acked, skip_invalid=True)
        if acked is not None:
            for key, count in acked.items():
                if count > self._acked.get(key, 0):
                    self._acked[key] = count
        batch = self._load_batch(raw_batch, version)
        if batch is not None:
            self._batch = batch
        raw_snapshot = document.get("snapshot")
        if raw_snapshot is not None:
            try:
                snapshot = _parse_snapshot(
                    json.dumps(raw_snapshot, separators=(",", ":")).encode("ascii")
                )
            except (ValueError, TypeError):
                snapshot = None
            if snapshot is not None:
                self._apply_snapshot(snapshot, persist=False)
        self._prune_ledger()

    def _load_batch(
        self, raw: object, version: int
    ) -> tuple[str, dict[tuple[str, str], int], float] | None:
        """Load the persisted active batch, or ``None`` if it is inconsistent."""
        if not isinstance(raw, dict):
            return None
        expected = (
            {"id", "items", "created_at"}
            if version == STATE_FILE_VERSION
            else {"id", "items"}
        )
        if set(raw) != expected:
            return None
        batch_id = raw["id"]
        if not isinstance(batch_id, str):
            return None
        try:
            canonical = str(uuid.UUID(batch_id))
        except ValueError:
            return None
        if canonical != batch_id:
            return None
        items = _parse_counter_list(raw["items"])
        if not items:
            return None
        # A batch item larger than the pending bytes for its key would make
        # used() negative; drop the batch so those bytes are resent instead.
        if any(count > self._pending.get(key, 0) for key, count in items.items()):
            return None
        if version == STATE_FILE_VERSION:
            created_at = raw["created_at"]
            if (
                isinstance(created_at, bool)
                or not isinstance(created_at, (int, float))
                or not math.isfinite(created_at)
                or created_at < 0
            ):
                return None
            timestamp = float(created_at)
        else:
            timestamp = float(self._clock())
        return batch_id, items, timestamp
