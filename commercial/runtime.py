"""Yerel ticari operatör CLI'si ve loopback runtime orkestrasyonu.

Bu modül tek makinede çalışan ticari kontrol düzlemini birleştirir:

* Özel (``0600``) SQLite veritabanı yolunu ve özel runtime yapılandırmasını
  doğrular; yapılandırma yalnızca açıkça güvenilen, loopback'teki VMess
  arka uçlarını kabul eder.
* Loopback ``Gateway`` ile isteğe bağlı loopback yönetim panelini aynı
  ``Pool(nodes)`` yaşam döngüsü altında çalıştırır. Dışarıya açık bind yoktur;
  TLS sonlandırma, belgelenmiş bir dış forwarder ile loopback ağ geçidine
  yönlendirilmelidir. Kişisel Flux Orbit yapılandırmasına dokunulmaz.
* Operatör hesabı/cihaz işlemlerini ve cihaz başına tek kullanımlık belirteç
  ile üretilmiş profili (yalnızca ``0600`` ve özel oluşturma ile) yönetir.
  Profil planı çağırandan değil, depodaki yetkili hesap durumundan gelir.
* Apple işlem/bildirim mutabakatını sınırlı imzalı gövdeyle çalıştırır;
  resmî Apple kimlik bilgileri yalnızca özel dosyadan okunur veya Python
  tarafında enjekte edilir. JWS, anahtar ve belirteçler loglanmaz.

Sırlar hata mesajlarına, günlüklere veya çıktıya yazılmaz. Bu modül üretim
dağıtımı, ödeme etkinleştirme veya mağaza yayını yapmaz.
"""

from __future__ import annotations

import argparse
import asyncio
import contextlib
import json
import math
import os
import re
import signal
import stat
import sys
import threading
import unicodedata
from collections.abc import Callable, Iterable, Mapping
from dataclasses import dataclass, field
from pathlib import Path
from typing import BinaryIO, Protocol, TextIO
from uuid import UUID

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import orbitlib  # noqa: E402
from commercial.policy import (  # noqa: E402
    MAX_COMPAT_SESSIONS,
    PLAN_FREE,
    PLAN_PREMIUM,
    UnknownPlanError,
)
from commercial.pool import Node, NodeStatus, Pool  # noqa: E402
from commercial.profile import ProfileCompatibilityError, render_profile  # noqa: E402

try:
    from commercial.store import MIN_BYTES_PER_SECOND  # noqa: E402
except ImportError:  # pragma: no cover - store modülü yoksa güvenli taban
    MIN_BYTES_PER_SECOND = 4096

LOOPBACK_HOST = "127.0.0.1"
DEFAULT_GATEWAY_PORT = 8090

MAX_CONFIG_BYTES = 256 * 1024
MAX_APPLE_CREDENTIALS_BYTES = 64 * 1024
MAX_APPLE_KEY_BYTES = 64 * 1024
MAX_APPLE_ROOT_BYTES = 256 * 1024
MAX_APPLE_BODY_BYTES = 65536
MAX_DEVICE_LABEL_LENGTH = 48
MAX_REGION_LABEL_LENGTH = 200
UNLABELED_DEVICE_LABEL = "Adsız cihaz"

_SAFE_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
_CONFIG_KEYS = frozenset(
    {
        "domain",
        "gateway_port",
        "panel",
        "nodes",
        "probe_interval",
        "probe_timeout",
        "stale_after_seconds",
        "profile_exclude_ips",
        "plans",
    }
)
_PLAN_KEYS = frozenset(
    {"quota_bytes", "bytes_per_second", "max_sessions", "max_devices"}
)
_PLAN_NAMES = frozenset({PLAN_FREE, PLAN_PREMIUM})
_NODE_KEYS = frozenset(
    {
        "node_id",
        "region",
        "host",
        "port",
        "capacity",
        "trusted",
        "vmess_uuid",
        "ws_path",
    }
)
_PANEL_KEYS = frozenset({"port", "secret"})
_APPLE_KEYS = frozenset(
    {
        "bundle_id",
        "environment",
        "allowed_product_ids",
        "app_apple_id",
        "key_id",
        "issuer_id",
        "signing_key_file",
        "root_certificate_files",
    }
)


class RuntimeConfigError(ValueError):
    """Özel runtime yapılandırması veya yol doğrulaması başarısız."""


class PrivateFileError(RuntimeConfigError):
    """Özel dosya düzenli değil, sahibi yanlış veya izinleri fazla açık."""


class OperatorError(RuntimeError):
    """Operatör işlemi güvenli biçimde tamamlanamadı."""


class StorePort(Protocol):
    """Runtime'ın beklediği ticari depo arayüzü (enjekte edilebilir).

    Arayüz, diğer ticari katmanlarla uyum için dar tutulur. Gerçek üretim
    bağlantısı ``_open_store`` üzerinden yapılır; testler bu protokolü
    karşılayan sentetik bir depo enjekte eder.
    """

    def open_session(self, token: str) -> object | None: ...

    def debit(self, session_id: object, size: int) -> float | None: ...

    def session_active(self, session_id: object) -> bool: ...

    def close_session(self, session_id: object) -> None: ...

    def create_account(self) -> object: ...

    def list_snapshot(self) -> Mapping[str, object]: ...

    def issue_device(
        self,
        account_id: str,
        label: str | None = None,
    ) -> object: ...

    def revoke_device(self, device_id: str) -> object: ...

    def revoke_session(self, session_id: str) -> object: ...

    def apply_apple_state(self, state: object) -> bool: ...

    def apple_subscription_account(
        self,
        subscription_id: str,
        environment: str,
    ) -> str | UUID | None: ...

    def panel_snapshot(self) -> Mapping[str, object]: ...


@dataclass(frozen=True)
class PlanLimitsConfig:
    """Depo için operatör tarafından yapılandırılan plan limitleri.

    ``max_sessions`` yalnız uyumluluk alanıdır: yapılandırmada katı biçimde
    doğrulanır ama her zaman ``MAX_COMPAT_SESSIONS`` değerine normalize edilir.
    Hesap başına oturum tavanı ürün sınırı değildir; eşzamanlı bağlantı
    güvenliği Gateway'in global ``MAX_CONNECTIONS`` sınırındadır.
    """

    name: str
    quota_bytes: int
    bytes_per_second: int
    max_sessions: int
    max_devices: int


@dataclass(frozen=True)
class RuntimeConfig:
    """Doğrulanmış ticari runtime yapılandırması (panel parolası repr dışı)."""

    domain: str
    gateway_port: int
    panel_port: int | None
    panel_secret: str | None = field(repr=False)
    nodes: tuple[Node, ...]
    probe_interval: float
    probe_timeout: float
    stale_after_seconds: float
    profile_exclude_ips: tuple[str, ...]
    plans: tuple[PlanLimitsConfig, ...] = ()


@dataclass(frozen=True)
class IssuedDevice:
    """Bir kez teslim edilen cihaz belirteci ve üretilmiş profil."""

    account_id: str
    device_id: str
    token: str = field(repr=False)
    profile: dict[str, object] = field(repr=False)


# --- Özel dosya ve JSON yardımcıları -------------------------------------


def _get_field(item: object, *names: str) -> object:
    if isinstance(item, Mapping):
        for name in names:
            if name in item:
                return item[name]
        raise OperatorError("beklenen alan bulunamadı")
    for name in names:
        if hasattr(item, name):
            return getattr(item, name)
    raise OperatorError("beklenen alan bulunamadı")


def _has_field(item: object, name: str) -> bool:
    if isinstance(item, Mapping):
        return name in item
    return hasattr(item, name)


def _check_private_stat(st: os.stat_result, label: str) -> None:
    if not stat.S_ISREG(st.st_mode):
        raise PrivateFileError(f"{label} düzenli bir dosya olmalıdır")
    if st.st_uid != os.geteuid():
        raise PrivateFileError(f"{label} geçerli kullanıcıya ait olmalıdır")
    if st.st_mode & 0o077:
        raise PrivateFileError(f"{label} yalnızca sahibine özel olmalıdır")
    if not (st.st_mode & stat.S_IRUSR):
        raise PrivateFileError(f"{label} okunabilir olmalıdır")


def _validate_private_path(path: str | os.PathLike[str], label: str) -> None:
    target = Path(path)
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise PrivateFileError(f"{label} okunamadı") from exc
    if stat.S_ISLNK(st.st_mode):
        raise PrivateFileError(f"{label} sembolik bağlantı olamaz")
    _check_private_stat(st, label)


def _read_regular_bytes(
    path: str | os.PathLike[str],
    *,
    label: str,
    max_bytes: int,
    private: bool,
) -> bytes:
    target = Path(path)
    flags = os.O_RDONLY | os.O_NOFOLLOW | getattr(os, "O_CLOEXEC", 0)
    try:
        fd = os.open(target, flags)
    except OSError as exc:
        raise PrivateFileError(f"{label} okunamadı") from exc
    try:
        st = os.fstat(fd)
        if private:
            _check_private_stat(st, label)
        else:
            if not stat.S_ISREG(st.st_mode):
                raise PrivateFileError(f"{label} düzenli bir dosya olmalıdır")
        if st.st_size > max_bytes:
            raise PrivateFileError(f"{label} boyut sınırını aşıyor")
        chunks: list[bytes] = []
        remaining = max_bytes + 1
        while remaining > 0:
            chunk = os.read(fd, min(65536, remaining))
            if not chunk:
                break
            chunks.append(chunk)
            remaining -= len(chunk)
        data = b"".join(chunks)
        if len(data) > max_bytes:
            raise PrivateFileError(f"{label} boyut sınırını aşıyor")
        return data
    except OSError as exc:
        raise PrivateFileError(f"{label} okunamadı") from exc
    finally:
        os.close(fd)


def _read_private_bytes(
    path: str | os.PathLike[str],
    *,
    label: str,
    max_bytes: int,
) -> bytes:
    return _read_regular_bytes(
        path,
        label=label,
        max_bytes=max_bytes,
        private=True,
    )


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise RuntimeConfigError("yinelenen JSON alanı")
        result[key] = value
    return result


def _parse_json_object(data: bytes, *, label: str) -> dict[str, object]:
    try:
        parsed = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except RuntimeConfigError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise RuntimeConfigError(f"{label} geçerli JSON değil") from None
    if not isinstance(parsed, dict):
        raise RuntimeConfigError(f"{label} bir JSON nesnesi olmalıdır")
    return parsed


def prepare_private_db_path(path: str | os.PathLike[str]) -> Path:
    """DB yolunu doğrular; yoksa özel (``0600``) düzenli dosya olarak oluşturur."""
    target = Path(path)
    if not str(target):
        raise RuntimeConfigError("veritabanı yolu boş olamaz")
    try:
        _validate_private_path(target, "veritabanı dosyası")
        return target
    except PrivateFileError:
        # Dosya yoksa oluştur; diğer hatalar (symlink, izin) korunur.
        if target.exists() or target.is_symlink():
            raise
    parent = target.parent
    if not parent.is_dir():
        raise RuntimeConfigError("veritabanı üst dizini mevcut değil")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(target, flags, 0o600)
    except FileExistsError:
        _validate_private_path(target, "veritabanı dosyası")
        return target
    except OSError as exc:
        raise RuntimeConfigError("veritabanı dosyası oluşturulamadı") from exc
    try:
        os.fchmod(fd, 0o600)
    finally:
        os.close(fd)
    _validate_private_path(target, "veritabanı dosyası")
    return target


# --- Yapılandırma doğrulaması --------------------------------------------


def _strict_int(value: object, label: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise RuntimeConfigError(f"{label} tam sayı olmalıdır")
    return value


def _strict_float(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise RuntimeConfigError(f"{label} sayı olmalıdır")
    number = float(value)
    if not math.isfinite(number):
        raise RuntimeConfigError(f"{label} sonlu olmalıdır")
    return number


def _safe_identifier(value: object, label: str) -> str:
    if not isinstance(value, str) or _SAFE_ID_RE.fullmatch(value) is None:
        raise RuntimeConfigError(f"{label} güvenli kimlik olmalıdır")
    return value


def _safe_label(value: object, label: str, max_length: int) -> str:
    if (
        not isinstance(value, str)
        or not value
        or not value.strip()
        or len(value) > max_length
        or any(
            unicodedata.category(char) in ("Cc", "Cf")
            for char in value
        )
    ):
        raise RuntimeConfigError(f"{label} geçersiz")
    return value


def _device_label_limit(store: object) -> int:
    limit = getattr(store, "MAX_DEVICE_LABEL_LENGTH", MAX_DEVICE_LABEL_LENGTH)
    if isinstance(limit, bool) or not isinstance(limit, int) or limit <= 0:
        return MAX_DEVICE_LABEL_LENGTH
    return limit


def _validate_panel_secret(value: object) -> str:
    if (
        not isinstance(value, str)
        or not 16 <= len(value) <= 1024
        or any(ord(char) < 0x21 or ord(char) > 0x7E for char in value)
    ):
        raise RuntimeConfigError("panel parolası geçersiz")
    return value


def _parse_nodes(raw: object) -> tuple[Node, ...]:
    if not isinstance(raw, (list, tuple)) or not raw:
        raise RuntimeConfigError("en az bir güvenilir loopback düğümü gerekli")
    nodes: list[Node] = []
    seen: set[str] = set()
    for entry in raw:
        if not isinstance(entry, Mapping) or set(entry) != _NODE_KEYS:
            raise RuntimeConfigError("düğüm yapılandırması geçersiz")
        node_id = _safe_identifier(entry["node_id"], "node_id")
        region = _safe_label(entry["region"], "region", MAX_REGION_LABEL_LENGTH)
        if entry["host"] != LOOPBACK_HOST:
            raise RuntimeConfigError("düğüm ana makinesi 127.0.0.1 olmalıdır")
        port = _strict_int(entry["port"], "node port")
        capacity = _strict_int(entry["capacity"], "node capacity")
        if entry["trusted"] is not True:
            raise RuntimeConfigError("düğüm açıkça güvenilir işaretlenmelidir")
        if entry["vmess_uuid"] != orbitlib.PUBLIC_VMESS_UUID:
            raise RuntimeConfigError("düğüm VMess UUID değeri uyumsuz")
        if entry["ws_path"] != orbitlib.WS_PATH:
            raise RuntimeConfigError("düğüm WebSocket yolu uyumsuz")
        if node_id in seen:
            raise RuntimeConfigError("yinelenen node_id")
        seen.add(node_id)
        try:
            nodes.append(
                Node(
                    node_id=node_id,
                    region=region,
                    port=port,
                    capacity=capacity,
                )
            )
        except (TypeError, ValueError) as exc:
            raise RuntimeConfigError("düğüm yapılandırması geçersiz") from exc
    return tuple(nodes)


def _parse_exclude_ips(raw: object) -> tuple[str, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, (list, tuple)):
        raise RuntimeConfigError("profile_exclude_ips bir liste olmalıdır")
    addresses: list[str] = []
    seen: set[str] = set()
    for value in raw:
        try:
            address = orbitlib.validate_public_ipv4(value)
        except (TypeError, ValueError) as exc:
            raise RuntimeConfigError(
                "profile_exclude_ips yalnızca genel IPv4 adresleri içerebilir"
            ) from exc
        if address in seen:
            raise RuntimeConfigError("yinelenen profile_exclude_ips adresi")
        seen.add(address)
        addresses.append(address)
    return tuple(addresses)


def _parse_plans(raw: object) -> tuple[PlanLimitsConfig, ...]:
    if raw is None:
        return ()
    if not isinstance(raw, Mapping) or not raw:
        raise RuntimeConfigError("plans boş olmayan bir nesne olmalıdır")
    if not set(raw) <= _PLAN_NAMES:
        raise RuntimeConfigError("plans yalnızca free/premium içerebilir")
    if PLAN_FREE not in raw:
        raise RuntimeConfigError(
            f"plans zorunlu '{PLAN_FREE}' planını içermelidir"
        )
    plans: list[PlanLimitsConfig] = []
    for name, entry in raw.items():
        if not isinstance(entry, Mapping) or set(entry) != _PLAN_KEYS:
            raise RuntimeConfigError("plan limitleri geçersiz")
        values: dict[str, int] = {}
        for key in ("quota_bytes", "bytes_per_second", "max_sessions", "max_devices"):
            value = _strict_int(entry[key], f"{name}.{key}")
            if value <= 0:
                raise RuntimeConfigError(f"{name}.{key} pozitif olmalıdır")
            values[key] = value
        if values["bytes_per_second"] < MIN_BYTES_PER_SECOND:
            raise RuntimeConfigError(
                f"{name}.bytes_per_second en az "
                f"{MIN_BYTES_PER_SECOND} olmalıdır"
            )
        plans.append(
            PlanLimitsConfig(
                name=str(name),
                quota_bytes=values["quota_bytes"],
                bytes_per_second=values["bytes_per_second"],
                # Yapılandırma alanı uyumluluk için katı doğrulanır, ancak
                # hesap düzeyinde oturum tavanı uygulanmaz: depoya nötr
                # uyumluluk değeri aktarılır.
                max_sessions=MAX_COMPAT_SESSIONS,
                max_devices=values["max_devices"],
            )
        )
    return tuple(plans)


def parse_runtime_config(raw: object) -> RuntimeConfig:
    """JSON nesnesini katı biçimde doğrulanmış yapılandırmaya dönüştürür."""
    if not isinstance(raw, Mapping):
        raise RuntimeConfigError("yapılandırma bir JSON nesnesi olmalıdır")
    if not set(raw) <= _CONFIG_KEYS:
        raise RuntimeConfigError("yapılandırmada bilinmeyen alan var")

    domain_raw = raw.get("domain")
    if not isinstance(domain_raw, str):
        raise RuntimeConfigError("domain metin olmalıdır")
    try:
        domain = orbitlib.validate_domain(domain_raw)
    except ValueError as exc:
        raise RuntimeConfigError("domain geçersiz") from exc

    gateway_port = raw.get("gateway_port", DEFAULT_GATEWAY_PORT)
    gateway_port = _strict_int(gateway_port, "gateway_port")
    if not 0 <= gateway_port <= 65535:
        raise RuntimeConfigError("gateway_port 0-65535 arasında olmalıdır")

    panel_port: int | None = None
    panel_secret: str | None = None
    if "panel" in raw and raw["panel"] is not None:
        panel = raw["panel"]
        if not isinstance(panel, Mapping) or set(panel) != _PANEL_KEYS:
            raise RuntimeConfigError("panel yapılandırması geçersiz")
        panel_port = _strict_int(panel["port"], "panel port")
        if not 0 <= panel_port <= 65535:
            raise RuntimeConfigError("panel portu 0-65535 arasında olmalıdır")
        panel_secret = _validate_panel_secret(panel["secret"])

    probe_interval = _strict_float(
        raw.get("probe_interval", 5.0), "probe_interval"
    )
    if probe_interval <= 0:
        raise RuntimeConfigError("probe_interval pozitif olmalıdır")
    probe_timeout = _strict_float(
        raw.get("probe_timeout", 0.5), "probe_timeout"
    )
    if probe_timeout <= 0:
        raise RuntimeConfigError("probe_timeout pozitif olmalıdır")
    stale_after_seconds = _strict_float(
        raw.get("stale_after_seconds", 30.0), "stale_after_seconds"
    )
    if stale_after_seconds < 0:
        raise RuntimeConfigError("stale_after_seconds negatif olamaz")

    nodes = _parse_nodes(raw.get("nodes"))
    exclude_ips = _parse_exclude_ips(raw.get("profile_exclude_ips"))
    plans = _parse_plans(raw.get("plans"))

    return RuntimeConfig(
        domain=domain,
        gateway_port=gateway_port,
        panel_port=panel_port,
        panel_secret=panel_secret,
        nodes=nodes,
        probe_interval=probe_interval,
        probe_timeout=probe_timeout,
        stale_after_seconds=stale_after_seconds,
        profile_exclude_ips=exclude_ips,
        plans=plans,
    )


def load_runtime_config(path: str | os.PathLike[str]) -> RuntimeConfig:
    """Özel yapılandırma dosyasını okur ve doğrular."""
    data = _read_private_bytes(
        path,
        label="runtime yapılandırması",
        max_bytes=MAX_CONFIG_BYTES,
    )
    return parse_runtime_config(
        _parse_json_object(data, label="runtime yapılandırması")
    )


# --- Profil üretimi ve operatör işlemleri --------------------------------


def _enable_udp_option(value: object) -> bool:
    """UDP seçeneğini katı biçimde mantıksal değere indirger."""
    if not isinstance(value, bool):
        raise OperatorError("UDP seçeneği mantıksal değer olmalıdır")
    return value


def generate_commercial_profile(
    *,
    plan: str,
    domain: str,
    token: str,
    exclude_ips: Iterable[str] = (),
    enable_udp: bool = False,
) -> dict[str, object]:
    """Depodaki yetkili plana göre ticari istemci profilini üretir.

    ``plan`` çağırandan alınmaz; çağıran bunu Store hesabından okur. Geçersiz
    plan veya uyumsuz profil yönlendirme yapılmadan reddedilir. ``enable_udp``
    varsayılan olarak kapalıdır (TCP-only); açıkça istenirse yalnızca UDP reddi
    kaldırılır, DNS hijack ve IPv6 reddi korunur.
    """
    if plan not in (PLAN_FREE, PLAN_PREMIUM):
        raise OperatorError("depodaki hesap planı geçersiz")
    udp = _enable_udp_option(enable_udp)
    try:
        token = orbitlib.validate_auth_token(token)
        base = orbitlib.build_client_config(
            domain,
            orbitlib.PUBLIC_VMESS_UUID,
            token,
            exclude_ips=tuple(exclude_ips),
            enable_udp=udp,
        )
        return render_profile(plan, base)
    except (ProfileCompatibilityError, UnknownPlanError, ValueError) as exc:
        raise OperatorError("profil üretilemedi") from exc


def _account_id(account: object) -> str:
    if isinstance(account, UUID):
        value: object = str(account)
    elif isinstance(account, str):
        value = account
    else:
        value = _get_field(account, "account_id", "id")
        if isinstance(value, UUID):
            value = str(value)
    if not isinstance(value, str) or not value:
        raise OperatorError("hesap kimliği geçersiz")
    return value


def _account_plan(account: object) -> str:
    value = _get_field(account, "plan")
    if value not in (PLAN_FREE, PLAN_PREMIUM):
        raise OperatorError("hesap planı geçersiz")
    return str(value)


def _require_account(store: object, account_id: str) -> object:
    lister = getattr(store, "list_snapshot", None)
    if not callable(lister):
        raise OperatorError("depo hesap arayüzünü sunmuyor")
    snapshot = lister()
    if not isinstance(snapshot, Mapping):
        raise OperatorError("depo hesap anlık görüntüsü geçersiz")
    accounts = snapshot.get("accounts")
    if not isinstance(accounts, (list, tuple)):
        raise OperatorError("depo hesap anlık görüntüsü geçersiz")
    for item in accounts:
        if _account_id(item) == account_id:
            return item
    raise OperatorError("hesap bulunamadı")


def _call_issue_device(store: object, account_id: str, label: str) -> object:
    method = getattr(store, "issue_device", None)
    if not callable(method):
        raise OperatorError("depo cihaz arayüzünü sunmuyor")
    return method(account_id, label=label)


def _issued_device(result: object) -> tuple[str, str]:
    if isinstance(result, tuple) and len(result) == 2:
        device_id, token = result
    else:
        device_id = _get_field(result, "device_id", "id")
        token = _get_field(result, "token")
    if isinstance(device_id, UUID):
        device_id = str(device_id)
    if not isinstance(device_id, str) or not device_id:
        raise OperatorError("cihaz kimliği geçersiz")
    if not isinstance(token, str) or not token:
        raise OperatorError("cihaz belirteci geçersiz")
    return device_id, token


def create_account(store: object) -> str:
    """Varsayılan (Free) hesap oluşturur ve hesap kimliğini döndürür."""
    method = getattr(store, "create_account", None)
    if not callable(method):
        raise OperatorError("depo hesap arayüzünü sunmuyor")
    return _account_id(method())


def issue_device(
    store: object,
    config: RuntimeConfig,
    account_id: str,
    *,
    label: str,
    enable_udp: bool = False,
) -> IssuedDevice:
    """Hesap için cihaz/tek kullanımlık belirteç üretir ve profili oluşturur.

    ``enable_udp`` varsayılan olarak kapalıdır; cihaz üretilmeden önce katı
    biçimde doğrulanır ve profile aynen aktarılır.
    """
    enable_udp = _enable_udp_option(enable_udp)
    label = _safe_label(label, "cihaz etiketi", _device_label_limit(store))
    account = _require_account(store, account_id)
    _account_plan(account)
    try:
        issued = _call_issue_device(store, account_id, label)
    except (TypeError, OperatorError):
        raise
    except Exception as exc:
        message = str(exc).lower()
        if "label" in message or "etiket" in message:
            raise OperatorError(
                "cihaz etiketi depo tarafından reddedildi"
            ) from None
        raise
    device_id, token = _issued_device(issued)
    try:
        # Plan yayınlama sırasında değişmiş olabilir; yetkili planı yeniden oku.
        authoritative = _require_account(store, account_id)
        plan = _account_plan(authoritative)
        profile = generate_commercial_profile(
            plan=plan,
            domain=config.domain,
            token=token,
            exclude_ips=config.profile_exclude_ips,
            enable_udp=enable_udp,
        )
    except Exception:
        # Belirteç teslim edilemiyorsa cihazı geri alma best-effort yapılır.
        with contextlib.suppress(Exception):
            revoke_device(store, device_id)
        raise
    return IssuedDevice(
        account_id=account_id,
        device_id=device_id,
        token=token,
        profile=profile,
    )


def revoke_device(store: object, device_id: str) -> None:
    """Cihazı iptal eder; belirteç/sır loglanmaz."""
    if not isinstance(device_id, str) or not device_id:
        raise OperatorError("cihaz kimliği geçersiz")
    method = getattr(store, "revoke_device", None)
    if not callable(method):
        raise OperatorError("depo cihaz arayüzünü sunmuyor")
    method(device_id)


def _validate_output_target(path: str | os.PathLike[str]) -> Path:
    target = Path(path)
    if not str(target):
        raise OperatorError("çıktı yolu boş olamaz")
    if not target.parent.is_dir():
        raise OperatorError("çıktı üst dizini mevcut değil")
    if os.path.lexists(target):
        raise OperatorError("çıktı dosyası zaten var")
    return target


def write_device_bundle(path: str | os.PathLike[str], issued: IssuedDevice) -> None:
    """Tek kullanımlık belirteç ve profili yalnızca bir kez, ``0600`` yazar."""
    target = _validate_output_target(path)
    document = {
        "version": 1,
        "account_id": issued.account_id,
        "device_id": issued.device_id,
        "token": issued.token,
        "profile": issued.profile,
    }
    payload = (
        json.dumps(document, sort_keys=True, indent=2, ensure_ascii=True) + "\n"
    ).encode("utf-8")
    flags = (
        os.O_WRONLY
        | os.O_CREAT
        | os.O_EXCL
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
    )
    try:
        fd = os.open(target, flags, 0o600)
    except FileExistsError as exc:
        raise OperatorError("çıktı dosyası zaten var") from exc
    except OSError as exc:
        raise OperatorError("çıktı dosyası oluşturulamadı") from exc
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(payload)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise OSError("short write")
            view = view[written:]
        os.fsync(fd)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.close(fd)
        fd = -1
        with contextlib.suppress(OSError):
            os.unlink(target)
        raise OperatorError("çıktı dosyası yazılamadı") from exc
    finally:
        if fd >= 0:
            os.close(fd)


# --- Apple operatör mutabakatı ------------------------------------------


def _apple_summary(state: object) -> dict[str, object]:
    account_id = _get_field(state, "account_id")
    if isinstance(account_id, UUID):
        account_id = str(account_id)
    if not isinstance(account_id, str) or not account_id:
        raise OperatorError("Apple hesap bağı geçersiz")
    active = _get_field(state, "active")
    if not isinstance(active, bool):
        raise OperatorError("Apple yetki durumu geçersiz")
    summary: dict[str, object] = {
        "account_id": account_id,
        "active": active,
    }
    for name in ("status", "expires_at", "checked_at", "environment", "product_id"):
        if not _has_field(state, name):
            continue
        value = _get_field(state, name)
        if name == "status":
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or not 1 <= value <= 5
            ):
                raise OperatorError("Apple durum kodu geçersiz")
        elif name == "expires_at":
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value <= 0
            ):
                raise OperatorError("Apple bitiş zamanı geçersiz")
        elif name == "checked_at":
            if (
                isinstance(value, bool)
                or not isinstance(value, int)
                or value < 0
            ):
                raise OperatorError("Apple kontrol zamanı geçersiz")
        elif name == "environment":
            if not isinstance(value, str) or value not in (
                "Sandbox",
                "Production",
            ):
                raise OperatorError("Apple ortamı geçersiz")
        elif name == "product_id":
            if not isinstance(value, str) or not value:
                raise OperatorError("Apple ürün kimliği geçersiz")
        summary[name] = value
    return summary


def _validate_apple_state(state: object, *, expected_account: UUID | None) -> UUID:
    if state is None:
        raise OperatorError("Apple kanonik durumu üretilemedi")
    account_id = _get_field(state, "account_id")
    if not isinstance(account_id, UUID):
        raise OperatorError("Apple hesap bağı geçersiz")
    if expected_account is not None and account_id != expected_account:
        raise OperatorError("Apple hesap bağı beklenen hesapla uyuşmuyor")
    active = _get_field(state, "active")
    if not isinstance(active, bool):
        raise OperatorError("Apple yetki durumu geçersiz")
    subscription_id = _get_field(state, "subscription_id")
    if not isinstance(subscription_id, str) or not subscription_id:
        raise OperatorError("Apple abonelik bağı geçersiz")
    environment = _get_field(state, "environment")
    if environment not in ("Sandbox", "Production"):
        raise OperatorError("Apple ortamı geçersiz")
    return account_id


class AppleOperator:
    """Doğrulanmış Apple durumunu kanonik depo durumuna uygular."""

    def __init__(self, store: object, adapter: object) -> None:
        for name in ("verify_transaction", "reconcile_notification"):
            if not callable(getattr(adapter, name, None)):
                raise OperatorError("Apple bağdaştırıcısı geçersiz")
        self._store = store
        self._adapter = adapter

    def reconcile_transaction(
        self,
        signed_body: str,
        *,
        account_id: UUID,
    ) -> dict[str, object]:
        if not isinstance(account_id, UUID):
            raise OperatorError("hesap kimliği UUID olmalıdır")
        _require_account(self._store, str(account_id))
        try:
            state = self._adapter.verify_transaction(
                signed_body,
                account_id=account_id,
            )
        except Exception:
            raise OperatorError(
                "Apple işlem doğrulaması veya kanonik sorgu başarısız"
            ) from None
        _validate_apple_state(state, expected_account=account_id)
        self._apply(state)
        return _apple_summary(state)

    def reconcile_notification(
        self,
        signed_body: str,
        *,
        expected_account_id: UUID | None = None,
    ) -> dict[str, object]:
        if expected_account_id is not None:
            if not isinstance(expected_account_id, UUID):
                raise OperatorError("hesap kimliği UUID olmalıdır")
            _require_account(self._store, str(expected_account_id))
        try:
            state = self._adapter.reconcile_notification(
                signed_body,
                expected_account_id=expected_account_id,
            )
        except Exception:
            raise OperatorError(
                "Apple bildirimi doğrulaması veya kanonik sorgu başarısız"
            ) from None
        account_id = _validate_apple_state(
            state,
            expected_account=expected_account_id,
        )
        if expected_account_id is None:
            subscription_id = _get_field(state, "subscription_id")
            environment = _get_field(state, "environment")
            lookup = getattr(
                self._store,
                "apple_subscription_account",
                None,
            )
            if not callable(lookup):
                raise OperatorError("depo abonelik arayüzünü sunmuyor")
            bound = lookup(subscription_id, environment)
            if bound is None:
                raise OperatorError(
                    "bildirim aboneliği bağlı bir hesaba ait değil"
                )
            bound_id = str(bound)
            if bound_id != str(account_id):
                raise OperatorError(
                    "bildirim aboneliği bağlı hesapla uyuşmuyor"
                )
        _require_account(self._store, str(account_id))
        self._apply(state)
        return _apple_summary(state)

    def _apply(self, state: object) -> None:
        method = getattr(self._store, "apply_apple_state", None)
        if not callable(method):
            raise OperatorError("depo Apple arayüzünü sunmuyor")
        try:
            result = method(state)
        except OperatorError:
            raise
        except Exception:
            raise OperatorError("Apple durumu uygulanamadı") from None
        if result is False:
            raise OperatorError(
                "Apple durumu eskimiş veya oynatılmış (stale/replay)"
            )
        if result is not True:
            raise OperatorError("depo Apple durumunu doğrulamadı")


def _default_apple_adapter(path: str | os.PathLike[str]) -> object:
    """Resmî Apple bileşenlerini yalnızca özel dosyalardan kurar."""
    raw = _read_private_bytes(
        path,
        label="Apple yapılandırması",
        max_bytes=MAX_APPLE_CREDENTIALS_BYTES,
    )
    data = _parse_json_object(raw, label="Apple yapılandırması")
    if not set(data) <= _APPLE_KEYS:
        raise RuntimeConfigError("Apple yapılandırmasında bilinmeyen alan var")
    required = _APPLE_KEYS - {"app_apple_id"}
    if not required <= set(data):
        raise RuntimeConfigError("Apple yapılandırması eksik")

    base = Path(path).parent
    signing_key_path = _resolve_credential_path(
        data["signing_key_file"], base, "signing_key_file"
    )
    root_paths_raw = data["root_certificate_files"]
    if not isinstance(root_paths_raw, (list, tuple)) or not root_paths_raw:
        raise RuntimeConfigError("root_certificate_files boş olamaz")
    root_paths = [
        _resolve_credential_path(item, base, "root_certificate_files")
        for item in root_paths_raw
    ]
    signing_key = _read_private_bytes(
        signing_key_path,
        label="Apple imzalama anahtarı",
        max_bytes=MAX_APPLE_KEY_BYTES,
    )
    roots = [
        _read_regular_bytes(
            root_path,
            label="Apple kök sertifikası",
            max_bytes=MAX_APPLE_ROOT_BYTES,
            private=False,
        )
        for root_path in root_paths
    ]
    key_id = data["key_id"]
    issuer_id = data["issuer_id"]
    if not isinstance(key_id, str) or not key_id:
        raise RuntimeConfigError("key_id geçersiz")
    if not isinstance(issuer_id, str) or not issuer_id:
        raise RuntimeConfigError("issuer_id geçersiz")
    app_apple_id = data.get("app_apple_id")

    from commercial.apple import (  # noqa: PLC0415
        AppleSubscriptionAdapter,
        AppleSubscriptionConfig,
        create_official_components,
    )

    config = AppleSubscriptionConfig(
        bundle_id=data["bundle_id"],
        environment=data["environment"],
        allowed_product_ids=data["allowed_product_ids"],
        app_apple_id=app_apple_id,
    )
    verifier, client = create_official_components(
        config,
        signing_key=signing_key,
        key_id=key_id,
        issuer_id=issuer_id,
        root_certificates=roots,
    )
    return AppleSubscriptionAdapter(config, verifier, client)


def _resolve_credential_path(value: object, base: Path, label: str) -> Path:
    if not isinstance(value, str) or not value:
        raise RuntimeConfigError(f"{label} geçersiz")
    path = Path(value)
    return path if path.is_absolute() else base / path


def read_signed_body(
    source: str | os.PathLike[str],
    *,
    stdin: BinaryIO | None = None,
) -> str:
    """İmzalı gövdeyi sınırlı boyutta stdin veya düzenli dosyadan okur."""
    text_source = str(source)
    if text_source == "-":
        stream = sys.stdin.buffer if stdin is None else stdin
        data = stream.read(MAX_APPLE_BODY_BYTES + 1)
    else:
        data = _read_regular_bytes(
            text_source,
            label="imzalı Apple gövdesi",
            max_bytes=MAX_APPLE_BODY_BYTES,
            private=False,
        )
    if isinstance(data, str):
        data = data.encode("utf-8")
    if len(data) > MAX_APPLE_BODY_BYTES:
        raise OperatorError("imzalı Apple gövdesi boyut sınırını aşıyor")
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise OperatorError("imzalı Apple gövdesi geçersiz") from exc
    text = text.strip()
    if not text:
        raise OperatorError("imzalı Apple gövdesi boş")
    return text


# --- Panel adaptörü ve thread-güvenli düğüm önbelleği --------------------


class _NodeStatusCache:
    """Olay döngüsü düğüm anlık görüntüsünü panel thread'ine güvenle taşır."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._statuses: tuple[NodeStatus, ...] = ()

    def publish(self, statuses: Iterable[NodeStatus]) -> None:
        snapshot = tuple(statuses)
        with self._lock:
            self._statuses = snapshot

    def read(self) -> tuple[NodeStatus, ...]:
        with self._lock:
            return self._statuses


def _entry_field(entry: object, name: str) -> object:
    if isinstance(entry, Mapping):
        if name in entry:
            return entry[name]
        raise ValueError("snapshot field is missing")
    if hasattr(entry, name):
        return getattr(entry, name)
    raise ValueError("snapshot field is missing")


def _snapshot_nonneg_int(value: object) -> int:
    if type(value) is not int or value < 0:
        raise ValueError("snapshot integer is invalid")
    return value


def _snapshot_bool(value: object) -> bool:
    if not isinstance(value, bool):
        raise ValueError("snapshot boolean is invalid")
    return value


def _snapshot_id(value: object) -> str:
    if not isinstance(value, str) or _SAFE_ID_RE.fullmatch(value) is None:
        raise ValueError("snapshot identifier is invalid")
    return value


class CommercialPanelAdapter:
    """Paneli depoya ve thread-güvenli düğüm önbelleğine dar biçimde bağlar.

    Depodan gelen ham kayıtlar whitelist ile yeniden kurulur; belirteç,
    parola, hedef veya fazla alanlar panele asla geçmez. Düğüm durumu yalnızca
    olay döngüsünün yayımladığı kopyadan okunur.
    """

    def __init__(self, store: object, node_cache: _NodeStatusCache) -> None:
        for name in ("panel_snapshot", "revoke_device", "revoke_session"):
            if not callable(getattr(store, name, None)):
                raise OperatorError("panel deposu gerekli işlemleri sunmuyor")
        self._store = store
        self._node_cache = node_cache

    def snapshot(self) -> Mapping[str, object]:
        raw = self._store.panel_snapshot()
        if not isinstance(raw, Mapping):
            raise ValueError("snapshot is not a mapping")
        accounts_raw = raw.get("accounts")
        if not isinstance(accounts_raw, (list, tuple)):
            raise ValueError("snapshot accounts is invalid")

        nodes = []
        for status in self._node_cache.read():
            nodes.append(
                {
                    "id": _snapshot_id(status.node_id),
                    "label": _safe_label(
                        status.region,
                        "düğüm etiketi",
                        MAX_REGION_LABEL_LENGTH,
                    ),
                    "capacity": _snapshot_nonneg_int(status.capacity),
                    "active_sessions": _snapshot_nonneg_int(
                        status.active_sessions
                    ),
                    "healthy": _snapshot_bool(status.healthy),
                }
            )

        accounts = []
        for account in accounts_raw:
            accounts.append(self._account(account))
        return {"nodes": nodes, "accounts": accounts}

    def _account(self, account: object) -> dict[str, object]:
        plan = _entry_field(account, "plan")
        if plan not in (PLAN_FREE, PLAN_PREMIUM):
            raise ValueError("snapshot plan is invalid")
        devices_raw = _entry_field(account, "devices")
        sessions_raw = _entry_field(account, "active_sessions")
        if not isinstance(devices_raw, (list, tuple)):
            raise ValueError("snapshot devices is invalid")
        if not isinstance(sessions_raw, (list, tuple)):
            raise ValueError("snapshot sessions is invalid")
        devices = []
        for device in devices_raw:
            device_id = _snapshot_id(_entry_field(device, "id"))
            raw_label = _entry_field(device, "label")
            if raw_label == "":
                raw_label = UNLABELED_DEVICE_LABEL
            label = _safe_label(
                raw_label,
                "cihaz etiketi",
                _device_label_limit(self._store),
            )
            devices.append(
                {
                    "id": device_id,
                    "label": label,
                    "revoked": _snapshot_bool(
                        _entry_field(device, "revoked")
                    ),
                }
            )
        sessions = []
        for session in sessions_raw:
            started_raw = (
                session.get("started_at")
                if isinstance(session, Mapping)
                else getattr(session, "started_at", None)
            )
            if started_raw is None:
                started_at: str | None = None
            elif isinstance(started_raw, (int, float)) and not isinstance(
                started_raw, bool
            ):
                if not math.isfinite(float(started_raw)):
                    raise ValueError("snapshot timestamp is invalid")
                started_at = _safe_label(
                    str(started_raw),
                    "oturum başlangıcı",
                    64,
                )
            else:
                started_at = _safe_label(
                    started_raw,
                    "oturum başlangıcı",
                    64,
                )
            sessions.append(
                {
                    "id": _snapshot_id(_entry_field(session, "id")),
                    "device_id": _snapshot_id(
                        _entry_field(session, "device_id")
                    ),
                    "node_id": _snapshot_id(
                        _entry_field(session, "node_id")
                    ),
                    "started_at": started_at,
                }
            )
        return {
            "id": _snapshot_id(_entry_field(account, "id")),
            "plan": plan,
            "quota_used_bytes": _snapshot_nonneg_int(
                _entry_field(account, "quota_used_bytes")
            ),
            "quota_limit_bytes": _snapshot_nonneg_int(
                _entry_field(account, "quota_limit_bytes")
            ),
            "devices": devices,
            "active_sessions": sessions,
        }

    def revoke_device(self, device_id: str) -> object:
        identifier = _snapshot_id(device_id)
        return self._store.revoke_device(identifier)

    def revoke_session(self, session_id: str) -> object:
        identifier = _snapshot_id(session_id)
        return self._store.revoke_session(identifier)


# --- Runtime orkestrasyonu ----------------------------------------------


def _default_gateway_factory(store: object, pool: Pool) -> object:
    from commercial.gateway import Gateway  # noqa: PLC0415

    return Gateway(store, pool, backend_host=LOOPBACK_HOST)


def _default_panel_factory(adapter: object, secret: str, port: int) -> object:
    from commercial.panel import create_server  # noqa: PLC0415

    return create_server(adapter, secret, port=port)


class Runtime:
    """Loopback ağ geçidi ve isteğe bağlı paneli yöneten küçük runtime.

    Sahiplik kuralı: ``gateway_factory`` ile üretilen ağ geçidi Runtime'a
    aittir ve kapanışta (başlatma hatası temizliği dahil) ``close()`` çağrılır;
    ikinci kapanış güvenlidir. Runtime hazır bir ağ geçidi nesnesi enjekte
    etmeyi desteklemez; çağıranın kendi oluşturup kullanmaya devam edeceği bir
    ağ geçidi kapatılmaz.
    """

    def __init__(
        self,
        config: RuntimeConfig,
        store: object,
        *,
        gateway_factory: Callable[[object, Pool], object] | None = None,
        panel_factory: Callable[[object, str, int], object] | None = None,
        panel_refresh_interval: float = 1.0,
    ) -> None:
        if not isinstance(config, RuntimeConfig):
            raise TypeError("config must be a RuntimeConfig")
        for name in (
            "open_session",
            "debit",
            "session_active",
            "close_session",
        ):
            if not callable(getattr(store, name, None)):
                raise OperatorError("depo ağ geçidi arayüzünü sunmuyor")
        if isinstance(panel_refresh_interval, bool) or not isinstance(
            panel_refresh_interval, (int, float)
        ):
            raise TypeError("panel_refresh_interval must be a number")
        if not math.isfinite(panel_refresh_interval) or panel_refresh_interval <= 0:
            raise ValueError("panel_refresh_interval must be positive")
        self.config = config
        self._store = store
        self._gateway_factory = (
            gateway_factory if gateway_factory is not None else _default_gateway_factory
        )
        self._panel_factory = (
            panel_factory if panel_factory is not None else _default_panel_factory
        )
        self._panel_refresh_interval = float(panel_refresh_interval)
        self._pool = Pool(
            config.nodes,
            probe_interval=config.probe_interval,
            probe_timeout=config.probe_timeout,
            stale_after_seconds=config.stale_after_seconds,
        )
        self._node_cache = _NodeStatusCache()
        self._server: asyncio.AbstractServer | None = None
        self._gateway: object | None = None
        self._panel_server: object | None = None
        self._panel_thread: threading.Thread | None = None
        self._refresh_task: asyncio.Task[None] | None = None
        self._started = False
        self._closed = False
        self.gateway_port: int | None = None
        self.panel_port: int | None = None

    @property
    def pool(self) -> Pool:
        return self._pool

    @property
    def node_statuses(self) -> tuple[NodeStatus, ...]:
        return self._node_cache.read()

    async def start(self) -> None:
        if self._closed:
            raise RuntimeError("runtime is closed")
        if self._started:
            return
        try:
            await self._pool.start()
            self._node_cache.publish(self._pool.snapshot())
            gateway = self._gateway_factory(self._store, self._pool)
            self._gateway = gateway
            handler = getattr(gateway, "handle", None)
            if not callable(handler):
                raise OperatorError("ağ geçidi işleyicisi geçersiz")
            server = await asyncio.start_server(
                handler,
                LOOPBACK_HOST,
                self.config.gateway_port,
            )
            self._server = server
            self.gateway_port = server.sockets[0].getsockname()[1]

            if self.config.panel_port is not None:
                assert self.config.panel_secret is not None
                adapter = CommercialPanelAdapter(self._store, self._node_cache)
                panel_server = self._panel_factory(
                    adapter,
                    self.config.panel_secret,
                    self.config.panel_port,
                )
                thread = threading.Thread(
                    target=panel_server.serve_forever,
                    kwargs={"poll_interval": 0.05},
                    name="commercial-panel",
                    daemon=True,
                )
                self._panel_server = panel_server
                self._panel_thread = thread
                thread.start()
                self.panel_port = int(panel_server.server_address[1])
                self._refresh_task = asyncio.create_task(
                    self._refresh_pool_snapshot(),
                    name="commercial-panel-pool-refresh",
                )
            self._started = True
        except BaseException:
            await self.close()
            raise

    async def _refresh_pool_snapshot(self) -> None:
        while True:
            await asyncio.sleep(self._panel_refresh_interval)
            self._node_cache.publish(self._pool.snapshot())

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        self._started = False
        refresh = self._refresh_task
        self._refresh_task = None
        if refresh is not None:
            refresh.cancel()
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await refresh
        server = self._server
        self._server = None
        if server is not None:
            server.close()
            with contextlib.suppress(Exception):
                await server.wait_closed()
        gateway = self._gateway
        self._gateway = None
        if gateway is not None:
            close_gateway = getattr(gateway, "close", None)
            if callable(close_gateway):
                with contextlib.suppress(Exception):
                    close_gateway()
        panel_server = self._panel_server
        panel_thread = self._panel_thread
        self._panel_server = None
        self._panel_thread = None
        if panel_server is not None:
            if panel_thread is not None and panel_thread.is_alive():
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(panel_server.shutdown)
            with contextlib.suppress(Exception):
                panel_server.server_close()
            if panel_thread is not None:
                with contextlib.suppress(Exception):
                    await asyncio.to_thread(panel_thread.join, 2.0)
        with contextlib.suppress(Exception):
            await self._pool.close()
        self.gateway_port = None
        self.panel_port = None

    async def __aenter__(self) -> Runtime:
        await self.start()
        return self

    async def __aexit__(self, exc_type: object, exc: object, tb: object) -> None:
        await self.close()


# --- CLI ------------------------------------------------------------------


def _default_store_factory(
    db_path: Path,
    config: RuntimeConfig | None = None,
) -> object:
    from commercial.store import PlanLimits, Store  # noqa: PLC0415

    if config is None or not config.plans:
        raise OperatorError("depo için --config plan limitleri gerekli")
    limits = {
        plan.name: PlanLimits(
            quota_bytes=plan.quota_bytes,
            bytes_per_second=plan.bytes_per_second,
            max_sessions=plan.max_sessions,
            max_devices=plan.max_devices,
        )
        for plan in config.plans
    }
    return Store(db_path, limits)


def _close_store(store: object) -> None:
    close = getattr(store, "close", None)
    if callable(close):
        close()


def _parse_uuid(value: object, label: str) -> UUID:
    if not isinstance(value, str):
        raise OperatorError(f"{label} UUID olmalıdır")
    try:
        parsed = UUID(value)
    except ValueError:
        raise OperatorError(f"{label} UUID olmalıdır") from None
    if str(parsed) != value.lower():
        raise OperatorError(f"{label} UUID olmalıdır")
    return parsed


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="commercial.runtime",
        description="Yerel Hyaena VPN ticari operatör CLI'si",
    )
    sub = parser.add_subparsers(dest="group", required=True)

    account = sub.add_parser("account", help="hesap işlemleri")
    account_sub = account.add_subparsers(dest="action", required=True)
    account_create = account_sub.add_parser("create", help="Free hesap oluştur")
    account_create.add_argument("--db", required=True)
    account_create.add_argument("--config")

    device = sub.add_parser("device", help="cihaz işlemleri")
    device_sub = device.add_subparsers(dest="action", required=True)
    device_issue = device_sub.add_parser(
        "issue", help="cihaz belirteci ve profil üret"
    )
    device_issue.add_argument("--db", required=True)
    device_issue.add_argument("--config", required=True)
    device_issue.add_argument("--account-id", required=True)
    device_issue.add_argument("--label", required=True)
    device_issue.add_argument("--out", required=True)
    device_issue.add_argument(
        "--enable-udp",
        action="store_true",
        help=(
            "UDP reddini kaldır (varsayılan kapalı; DNS hijack ve IPv6 reddi korunur)"
        ),
    )
    device_revoke = device_sub.add_parser("revoke", help="cihazı iptal et")
    device_revoke.add_argument("--db", required=True)
    device_revoke.add_argument("--config")
    device_revoke.add_argument("--device-id", required=True)

    apple = sub.add_parser("apple", help="Apple mutabakatı")
    apple_sub = apple.add_subparsers(dest="action", required=True)
    tx = apple_sub.add_parser(
        "reconcile-transaction",
        help="imzalı işlemi kanonik durumla mutabık kıl",
    )
    tx.add_argument("--db", required=True)
    tx.add_argument("--config")
    tx.add_argument("--apple-config", required=True)
    tx.add_argument("--account-id", required=True)
    tx.add_argument("--body", required=True)
    note = apple_sub.add_parser(
        "reconcile-notification",
        help="V2 bildirimini kanonik durumla mutabık kıl",
    )
    note.add_argument("--db", required=True)
    note.add_argument("--config")
    note.add_argument("--apple-config", required=True)
    note.add_argument("--expected-account-id")
    note.add_argument("--body", required=True)

    serve = sub.add_parser("serve", help="loopback ağ geçidi/paneli çalıştır")
    serve.add_argument("--db", required=True)
    serve.add_argument("--config", required=True)
    return parser


def _open(
    db: str,
    store_factory: Callable[[Path], object] | None,
    config: RuntimeConfig | None = None,
) -> object:
    db_path = prepare_private_db_path(db)
    if store_factory is None:
        return _default_store_factory(db_path, config)
    return store_factory(db_path)


def _optional_config(path: str | None) -> RuntimeConfig | None:
    return load_runtime_config(path) if path is not None else None


def _result_line(stdout: TextIO, payload: Mapping[str, object]) -> None:
    print(
        json.dumps(payload, sort_keys=True, ensure_ascii=True),
        file=stdout,
        flush=True,
    )


def _run_command(
    args: argparse.Namespace,
    *,
    store_factory: Callable[[Path], object] | None,
    apple_adapter_factory: Callable[[Path], object],
    stdin: BinaryIO | None,
    stdout: TextIO,
) -> None:
    if args.group == "account" and args.action == "create":
        config = _optional_config(getattr(args, "config", None))
        store = _open(args.db, store_factory, config)
        try:
            account_id = create_account(store)
        finally:
            _close_store(store)
        _result_line(stdout, {"account_id": account_id})
        return

    if args.group == "device" and args.action == "issue":
        config = load_runtime_config(args.config)
        _validate_output_target(args.out)
        store = _open(args.db, store_factory, config)
        try:
            issued = issue_device(
                store,
                config,
                args.account_id,
                label=args.label,
                enable_udp=args.enable_udp,
            )
            try:
                write_device_bundle(args.out, issued)
            except Exception:
                with contextlib.suppress(Exception):
                    revoke_device(store, issued.device_id)
                raise
        finally:
            _close_store(store)
        _result_line(
            stdout,
            {
                "account_id": issued.account_id,
                "device_id": issued.device_id,
                "out": str(args.out),
            },
        )
        return

    if args.group == "device" and args.action == "revoke":
        config = _optional_config(getattr(args, "config", None))
        store = _open(args.db, store_factory, config)
        try:
            revoke_device(store, args.device_id)
        finally:
            _close_store(store)
        _result_line(stdout, {"revoked_device_id": args.device_id})
        return

    if args.group == "apple":
        account_id = (
            _parse_uuid(args.account_id, "account-id")
            if getattr(args, "account_id", None) is not None
            else None
        )
        expected_id = (
            _parse_uuid(
                args.expected_account_id,
                "expected-account-id",
            )
            if getattr(args, "expected_account_id", None) is not None
            else None
        )
        config = _optional_config(getattr(args, "config", None))
        body = read_signed_body(args.body, stdin=stdin)
        _validate_private_path(
            args.apple_config,
            "Apple yapılandırması",
        )
        adapter = apple_adapter_factory(Path(args.apple_config))
        store = _open(args.db, store_factory, config)
        try:
            operator = AppleOperator(store, adapter)
            if args.action == "reconcile-transaction":
                assert account_id is not None
                summary = operator.reconcile_transaction(
                    body,
                    account_id=account_id,
                )
            else:
                summary = operator.reconcile_notification(
                    body,
                    expected_account_id=expected_id,
                )
        finally:
            _close_store(store)
        _result_line(stdout, summary)
        return

    if args.group == "serve":
        config = load_runtime_config(args.config)
        store = _open(args.db, store_factory, config)
        try:
            runtime = Runtime(config, store)
            asyncio.run(_serve_until_signal(runtime, stdout))
        finally:
            _close_store(store)
        return

    raise OperatorError("bilinmeyen komut")


async def _serve_until_signal(runtime: Runtime, stdout: TextIO) -> None:
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        with contextlib.suppress(NotImplementedError, RuntimeError):
            loop.add_signal_handler(sig, stop.set)
    try:
        await runtime.start()
        payload: dict[str, object] = {
            "gateway": f"{LOOPBACK_HOST}:{runtime.gateway_port}"
        }
        if runtime.panel_port is not None:
            payload["panel"] = f"{LOOPBACK_HOST}:{runtime.panel_port}"
        _result_line(stdout, payload)
        await stop.wait()
    finally:
        await runtime.close()
        for sig in (signal.SIGINT, signal.SIGTERM):
            with contextlib.suppress(NotImplementedError, RuntimeError):
                loop.remove_signal_handler(sig)


def main(
    argv: list[str] | None = None,
    *,
    store_factory: Callable[[Path], object] | None = None,
    apple_adapter_factory: Callable[[Path], object] = _default_apple_adapter,
    stdin: BinaryIO | None = None,
    stdout: TextIO | None = None,
    stderr: TextIO | None = None,
) -> int:
    """Operatör CLI giriş noktası; hata mesajları sır/JWS yansıtmaz."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    try:
        _run_command(
            args,
            store_factory=store_factory,
            apple_adapter_factory=apple_adapter_factory,
            stdin=stdin,
            stdout=out,
        )
    except (RuntimeConfigError, OperatorError) as exc:
        print(f"hata: {exc}", file=err)
        return 1
    except Exception:  # noqa: BLE001 - sır/JWS sızdırmadan genel hata
        print("hata: işlem tamamlanamadı", file=err)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
