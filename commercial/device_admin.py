#!/usr/bin/env python3
"""Cihaz kapsamlı D1 beta için operatör hazırlığı (provisioning).

Bu modül, cihaz kapsamlı D1 kontrol düzlemine (`accounts`, `devices`,
`retired_device_digests`, `account_lease`, `account_usage`, `grants`) yalnız
SQL üreterek yazar. Hedef şema
`commercial/control/device-prototype/migrations/0001_device_scoped.sql`
sözleşmesidir; `commercial/control/migrations/` altındaki legacy kontrol şeması
desteklenmez ve CLI her komutta açıkça `--schema device` ister. D1'e kendisi
bağlanmaz, ağ kullanmaz, kimlik bilgisi okumaz; SQL güvenilir mevcut Wrangler
adaptörüyle operatör tarafından uygulanır.

Sözleşme:

* **Açık şema sözleşmesi.** SQL yalnız device-prototype şemasına yöneliktir.
  Legacy `commercial/control/wrangler.toml` şeması farklı tablo/trigger
  kümesidir; üretilen SQL oraya uygulanmamalıdır. Operatör `--schema device`
  ile hedefi açıkça bildirir; varsayılan veya sessiz legacy hedefleme yoktur.
* **Yalnız özet SQL'e girer.** Yüksek entropili cihaz bearer'ı yalnız bellekte
  ve sahibine özel (`0600`) pakette tutulur. SQL yükü yalnız SHA-256 özetini,
  hesap kimliğini ve doğrulanmış sayısal limitleri taşır; bearer SQL'e,
  stdout'a, paket dışına veya hata mesajına asla yazılmaz.
* **Katı doğrulanmış, parametresiz SQL.** Her değer önce şemayla aynı katı
  kurallarla doğrulanır (hesap `[A-Za-z0-9_-]{1,64}`, özet 64 küçük harf hex,
  limitler sınırlı tam sayı), sonra literal olarak gömülür. Serbest metin
  yoktur ve yükte bağlı parametre (`?`) bulunmaz.
* **Plan varsayılanı ücretsizdir.** `--plan` verilmezse profil Free politikasıyla
  (Cloudflare DoH) üretilir; ham Premium Hyaena DNS'i varsayılan olamaz.
* **Issue en az bir `--exclude-ip` ister.** İstemci kurucusu sunucunun genel
  IPv4 adresini kendisi çözebilir; çevrimdışı yönetici aracı güvenli biçimde
  tahmin edemez. Değerler `orbitlib` ile katı genel IPv4 olarak doğrulanır ve
  TUN rota dışlamasına girer.
* **Paket bütünlüğü.** Paket yüklenirken bearer'ın SHA-256 özeti, profil
  başlığındaki bearer, Host alanı ve plan politikası birlikte doğrulanır;
  düzenlenmiş bearer/profil uyuşmazlığı reddedilir. Bearer loglanmaz.
* **Atomik tavanlar.** Hesap, davet ve cihaz tavanları aynı `INSERT ... SELECT`
  ifadesinin içindeki alt sorgularla denetlenir; D1/SQLite tek yazıcı olduğundan
  kontrol ile yazma arasında yarış yoktur. Hesap satırı yalnız cihaz kabul
  koşullarının tümü de sağlanıyorsa oluşturulur; tavan/dolu/süresi dolmuş issue
  sahipsiz hesap yuvası bırakmaz. Bunlar şema CHECK'i değildir: yalnız üretilen
  SQL'e uygulanır, doğrudan operatör yazımı tavanı aşabilir.
* **Hesap oturum tavanı yok.** `max_sessions` sütunu yalnız yetki şeması hâlâ
  zorunlu tuttuğu için `MAX_COMPAT_SESSIONS` uyumluluk değeriyle doldurulur ve
  katı biçimde doğrulanır; hesap başına eşzamanlı oturum sınırı uygulanmaz.
  Eşzamanlı bağlantı güvenliği Gateway'in global `MAX_CONNECTIONS` sınırındadır.
* **Sıra ve yeniden deneme.** Tüm belge ve SQL önce bellekte üretilir; paket
  ancak her şey hazır olduktan sonra `O_EXCL` + `0600` ile yazılır. Böylece
  yazma hatasında ortada belirteç ya da SQL kalmaz. Yük ifade ifade atomiktir
  (tek transaction değildir), idempotenttir ve aynı paketten yeniden üretilip
  güvenle tekrar uygulanabilir.
* **Askıda/belirsiz cihazı güvenli bildirme.** Yükün son `SELECT`'i
  `device_ready` (yalnız cihaz istenen hesaba ait ve `revoked = 0` ise),
  `device_revoked`, `device_other_account`, `device_retired`,
  `blocked_account_cap`, `blocked_account_absent`, `blocked_account_inactive`,
  `blocked_account_expired`, `blocked_device_cap`, `blocked_invite_cap` veya
  `blocked_unknown` durumunu ve yalnız sayaçları döndürür. Paket kaybolup SQL
  uygulanmışsa `audit` SQL'i cihaz özetlerini listeler ve `cleanup` SQL'i yalnız
  istenen hesaba ait cihazı kalıcı olarak emekliye ayırır; başka hesabın
  cihazına dokunmaz ve başka hesabı devre dışı bırakmaz.

Sabit tavanların anlamı ve şema bağımlılığı:

* `MAX_ACCOUNTS`: tüm hesap satırları. Hesaplar şemada silinemez, bu yüzden
  ömürlük bir tavandır; devre dışı bırakmak yer açmaz.
* `MAX_DEVICES_PER_ACCOUNT`: hesap başına etkin (revoked = 0) cihazlar.
  İptal edilen cihaz yeni cihaz yerini tüketmez.
* `MAX_INVITES`: bugüne dek kaydedilmiş bearer sayısı = cihaz satırları +
  emekli özetler. Silinen cihazın özeti kalıcı emekli olduğundan silmek davet
  yerini boşaltmaz. Ayrı bir davet tablosu olmadığı için davet tavanı bu
  toplam üzerinden uygulanır.

Gerçek sırlar depoya/teste konmaz; testler açıkça sentetik bearer kullanır.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import secrets
import stat
import sys
import time
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import orbitlib  # noqa: E402
from commercial.policy import (  # noqa: E402
    FREE_DNS_URL,
    MAX_COMPAT_SESSIONS,
    PLAN_FREE,
    PLAN_PREMIUM,
    PREMIUM_DNS_URL,
    UnknownPlanError,
)
from commercial.profile import (  # noqa: E402
    ProfileCompatibilityError,
    render_profile,
)

# Hedef D1 şeması açıkça device-prototype'tır. Legacy control şeması
# (`commercial/control/migrations`) farklı tablo kümesine sahiptir ve
# desteklenmez; CLI her komutta `--schema device` ister.
SCHEMA_DEVICE = "device"
SCHEMA_CHOICES = (SCHEMA_DEVICE,)
SCHEMA_CONTRACT = (
    "commercial/control/device-prototype/migrations/0001_device_scoped.sql"
)
DEVICE_MIGRATION_PATH = ROOT / SCHEMA_CONTRACT
_SCHEMA_HEADER = (
    f"-- Hedef şema: {SCHEMA_CONTRACT} (device-prototype).\n"
    "-- Legacy control şemasına (commercial/control/migrations) UYGULAMAYIN.\n"
)

# Küçük ve sabit beta tavanları. Değişiklik bilinçli bir dağıtım kararıdır.
MAX_ACCOUNTS = 8
MAX_DEVICES_PER_ACCOUNT = 3
MAX_INVITES = 24

BEARER_BYTES = 32
BUNDLE_VERSION = 1
MAX_BUNDLE_BYTES = 256 * 1024
MAX_SAFE_INTEGER = 9007199254740991

DEFAULT_QUOTA_BYTES = 1024 * 1024 * 1024
DEFAULT_RATE = 65536

# authority.js ile aynı sözleşmeler.
_ACCOUNT_ID_RE = re.compile(r"[A-Za-z0-9_-]{1,64}")
_DIGEST_RE = re.compile(r"[0-9a-f]{64}")
_BEARER_RE = re.compile(r"[A-Za-z0-9._~+/-]{32,512}={0,2}")

_ACCOUNT_KEYS = frozenset({"quota_bytes", "rate", "max_sessions", "valid_until"})
_BUNDLE_KEYS = frozenset(
    {
        "version",
        "created_at",
        "account_id",
        "account",
        "device_digest",
        "bearer",
        "profile",
    }
)


class DeviceAdminError(ValueError):
    """Operatör hazırlığı güvenli biçimde tamamlanamadı (sır içermez)."""


# --- Katı doğrulama -------------------------------------------------------


def _checked_int(value: object, label: str, minimum: int, maximum: int) -> int:
    if (
        isinstance(value, bool)
        or not isinstance(value, int)
        or not minimum <= value <= maximum
    ):
        raise DeviceAdminError(f"{label} geçersiz")
    return value


def validate_account_id(value: object) -> str:
    """Hesap kimliğini şemayla aynı kuralla doğrular."""
    if not isinstance(value, str) or _ACCOUNT_ID_RE.fullmatch(value) is None:
        raise DeviceAdminError("hesap kimliği geçersiz")
    return value


def validate_digest(value: object) -> str:
    """Cihaz özetini küçük harf 64 karakter SHA-256 hex olarak doğrular."""
    if not isinstance(value, str) or _DIGEST_RE.fullmatch(value) is None:
        raise DeviceAdminError("cihaz özeti geçersiz")
    return value


def validate_bearer(value: object) -> str:
    """Cihaz bearer'ını otoritenin kabul ettiği aralıkta doğrular."""
    if not isinstance(value, str) or _BEARER_RE.fullmatch(value) is None:
        raise DeviceAdminError("cihaz belirteci geçersiz")
    return value


def _sql_text(value: object, validator: Callable[[object], str]) -> str:
    checked = validator(value)
    # Doğrulayıcılar yalnız güvenli karakter kümelerine izin verir; yine de
    # tırnak veya NUL sızarsa SQL üretimi durur.
    if "'" in checked or "\x00" in checked:
        raise DeviceAdminError("SQL literali güvenli değil")
    return f"'{checked}'"


def _sql_int(value: object, label: str, minimum: int, maximum: int) -> str:
    return str(_checked_int(value, label, minimum, maximum))


# --- Bearer ve özet ------------------------------------------------------


def generate_bearer() -> str:
    """Kriptografik olarak rastgele, yüksek entropili cihaz bearer'ı üretir."""
    return validate_bearer(secrets.token_urlsafe(BEARER_BYTES))


def bearer_digest(bearer: str) -> str:
    """Bearer'ın D1'de saklanan küçük harf SHA-256 özetini döndürür."""
    return hashlib.sha256(validate_bearer(bearer).encode("ascii")).hexdigest()


def generate_account_id() -> str:
    """Şema karakter kümesine uyan rastgele hesap kimliği üretir."""
    return "acct_" + secrets.token_hex(8)


# --- Hesap limitleri -----------------------------------------------------


@dataclass(frozen=True)
class AccountLimits:
    """Yeni hesap satırı için doğrulanmış sayısal limitler.

    ``max_sessions`` yalnız uyumluluk alanıdır: yetki şeması sütunu zorunlu
    tutar ve değer katı biçimde doğrulanır, ancak ürün düzeyinde hesap oturum
    tavanı uygulanmaz. Varsayılan ``MAX_COMPAT_SESSIONS`` değeri gerçek bir
    sınır değil, şema alanını dolduran nötr bir değerdir; eşzamanlı bağlantı
    güvenliği Gateway'in global ``MAX_CONNECTIONS`` sınırındadır.
    """

    quota_bytes: int = DEFAULT_QUOTA_BYTES
    rate: int = DEFAULT_RATE
    max_sessions: int = MAX_COMPAT_SESSIONS
    valid_until: int | None = None

    def __post_init__(self) -> None:
        _checked_int(self.quota_bytes, "kota", 0, MAX_SAFE_INTEGER)
        _checked_int(self.rate, "hız", 1, MAX_SAFE_INTEGER)
        _checked_int(
            self.max_sessions, "oturum tavanı", 1, MAX_COMPAT_SESSIONS
        )
        if self.valid_until is not None:
            _checked_int(self.valid_until, "plan bitişi", 0, MAX_SAFE_INTEGER)

    def to_dict(self) -> dict[str, int | None]:
        return {
            "quota_bytes": self.quota_bytes,
            "rate": self.rate,
            "max_sessions": self.max_sessions,
            "valid_until": self.valid_until,
        }


# --- Profil üretimi -----------------------------------------------------


def build_profile(
    *,
    domain: str,
    bearer: str,
    plan: str | None = None,
    exclude_ips: Iterable[str] = (),
    enable_udp: bool = False,
) -> dict[str, Any]:
    """Cihaz bearer'ıyla Flux Orbit istemci profilini üretir.

    `plan` verilmezse güvenli varsayılan Free politikasıdır; ham Premium Hyaena
    DNS'i asla varsayılan olamaz. Bilinmeyen plan geri düşüş yapılmadan
    reddedilir. `enable_udp` yalnız istendiğinde ve `orbitlib` destekliyorsa
    doğrudan `orbitlib.build_client_config`'e geçirilir.
    """
    if not isinstance(enable_udp, bool):
        raise TypeError("enable_udp bir bool olmalıdır")
    entitlement_plan = PLAN_FREE if plan is None else plan
    try:
        options: dict[str, Any] = {}
        if enable_udp:
            options["enable_udp"] = True
        profile = orbitlib.build_client_config(
            domain,
            orbitlib.PUBLIC_VMESS_UUID,
            bearer,
            exclude_ips=tuple(exclude_ips),
            **options,
        )
        return render_profile(entitlement_plan, profile)
    except (ProfileCompatibilityError, UnknownPlanError, ValueError) as exc:
        raise DeviceAdminError("profil üretilemedi") from exc


# --- SQL üretimi --------------------------------------------------------


def _status_statement(account_id: str, digest: str) -> str:
    a = _sql_text(account_id, validate_account_id)
    d = _sql_text(digest, validate_digest)
    return f"""\
SELECT
  CASE
    WHEN EXISTS (SELECT 1 FROM retired_device_digests WHERE digest = {d})
      THEN 'device_retired'
    WHEN EXISTS (
      SELECT 1 FROM devices
      WHERE digest = {d} AND account_id <> {a}
    )
      THEN 'device_other_account'
    WHEN EXISTS (
      SELECT 1 FROM devices
      WHERE digest = {d} AND revoked <> 0
    )
      THEN 'device_revoked'
    WHEN EXISTS (SELECT 1 FROM devices WHERE digest = {d})
      THEN 'device_ready'
    WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE account_id = {a})
      AND (SELECT COUNT(*) FROM accounts) >= {MAX_ACCOUNTS}
      THEN 'blocked_account_cap'
    WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE account_id = {a})
      AND (
        (SELECT COUNT(*) FROM devices)
        + (SELECT COUNT(*) FROM retired_device_digests)
      ) >= {MAX_INVITES}
      THEN 'blocked_invite_cap'
    WHEN NOT EXISTS (SELECT 1 FROM accounts WHERE account_id = {a})
      THEN 'blocked_account_absent'
    WHEN (SELECT active FROM accounts WHERE account_id = {a}) = 0
      THEN 'blocked_account_inactive'
    WHEN (SELECT valid_until FROM accounts WHERE account_id = {a}) IS NOT NULL
      AND (SELECT valid_until FROM accounts WHERE account_id = {a})
        <= unixepoch()
      THEN 'blocked_account_expired'
    WHEN (
      SELECT COUNT(*) FROM devices
      WHERE account_id = {a} AND revoked = 0
    ) >= {MAX_DEVICES_PER_ACCOUNT}
      THEN 'blocked_device_cap'
    WHEN (
      (SELECT COUNT(*) FROM devices)
      + (SELECT COUNT(*) FROM retired_device_digests)
    ) >= {MAX_INVITES}
      THEN 'blocked_invite_cap'
    ELSE 'blocked_unknown'
  END AS provisioning_status,
  (SELECT COUNT(*) FROM accounts) AS accounts_total,
  (
    SELECT COUNT(*) FROM devices
    WHERE account_id = {a} AND revoked = 0
  ) AS account_active_devices,
  (
    (SELECT COUNT(*) FROM devices)
    + (SELECT COUNT(*) FROM retired_device_digests)
  ) AS invites_used;"""


def build_provision_sql(
    account_id: str,
    digest: str,
    account: AccountLimits | None = None,
) -> str:
    """Hesabı ve cihazı tavanlar altında oluşturan parametresiz SQL yükü.

    Hesap yoksa yalnız cihaz kabul koşullarının tümü de uygunsa oluşturulur;
    var olan hesap değiştirilmez. Cihaz yalnız hesap etkin/süresi dolmamış,
    özet ne mevcut ne emekli, cihaz ve davet tavanları uygunsa eklenir. Böylece
    reddedilen issue sahipsiz hesap yuvası bırakmaz. Son `SELECT` durumu
    bildirir; yük idempotenttir.
    """
    account_id = validate_account_id(account_id)
    digest = validate_digest(digest)
    limits = AccountLimits() if account is None else account
    if not isinstance(limits, AccountLimits):
        raise TypeError("account bir AccountLimits olmalıdır")

    a = _sql_text(account_id, validate_account_id)
    d = _sql_text(digest, validate_digest)
    quota = _sql_int(limits.quota_bytes, "kota", 0, MAX_SAFE_INTEGER)
    rate = _sql_int(limits.rate, "hız", 1, MAX_SAFE_INTEGER)
    sessions = _sql_int(
        limits.max_sessions, "oturum tavanı", 1, MAX_COMPAT_SESSIONS
    )
    valid_until = (
        "NULL"
        if limits.valid_until is None
        else _sql_int(limits.valid_until, "plan bitişi", 0, MAX_SAFE_INTEGER)
    )

    # Hesap satırı yalnız cihaz kabul koşullarının tümü de sağlanıyorsa
    # oluşturulur. Böylece cihaz eklenemediğinde (tavan, dolu, süresi dolmuş)
    # kalıcı bir hesap yuvası tüketilmez; önceden var olan hesap değiştirilmez.
    account_sql = f"""\
INSERT INTO accounts
  (account_id, active, revision, quota_bytes, rate, max_sessions, valid_until)
SELECT
  {a}, 1, 1, {quota}, {rate}, {sessions}, {valid_until}
WHERE NOT EXISTS (
    SELECT 1 FROM accounts WHERE account_id = {a}
  )
  AND (SELECT COUNT(*) FROM accounts) < {MAX_ACCOUNTS}
  AND NOT EXISTS (SELECT 1 FROM devices WHERE digest = {d})
  AND NOT EXISTS (SELECT 1 FROM retired_device_digests WHERE digest = {d})
  AND (
    SELECT COUNT(*) FROM devices
    WHERE account_id = {a} AND revoked = 0
  ) < {MAX_DEVICES_PER_ACCOUNT}
  AND (
    (SELECT COUNT(*) FROM devices)
    + (SELECT COUNT(*) FROM retired_device_digests)
  ) < {MAX_INVITES}
  AND ({valid_until} IS NULL OR {valid_until} > unixepoch());"""

    device_sql = f"""\
INSERT INTO devices (digest, account_id, revoked)
SELECT {d}, {a}, 0
WHERE EXISTS (
    SELECT 1 FROM accounts
    WHERE account_id = {a}
      AND active = 1
      AND (valid_until IS NULL OR valid_until > unixepoch())
  )
  AND NOT EXISTS (
    SELECT 1 FROM devices WHERE digest = {d}
  )
  AND NOT EXISTS (
    SELECT 1 FROM retired_device_digests WHERE digest = {d}
  )
  AND (
    SELECT COUNT(*) FROM devices
    WHERE account_id = {a} AND revoked = 0
  ) < {MAX_DEVICES_PER_ACCOUNT}
  AND (
    (SELECT COUNT(*) FROM devices)
    + (SELECT COUNT(*) FROM retired_device_digests)
  ) < {MAX_INVITES};"""

    header = (
        "-- Hyaena cihaz kapsamlı D1 beta hazırlığı.\n"
        + _SCHEMA_HEADER
        + f"-- Cihaz özeti (bearer'ın SHA-256'sı): {digest}\n"
        "-- Bearer bu yükte YOKTUR. Yalnız güvenilir Wrangler adaptörüyle\n"
        "-- uygulayın ve son durum satırını okuyun."
    )
    return "\n\n".join(
        (header, account_sql, device_sql, _status_statement(account_id, digest))
    ) + "\n"


def build_status_sql(account_id: str, digest: str) -> str:
    """Salt okunur durum SQL'i; bearer içermez."""
    validate_account_id(account_id)
    validate_digest(digest)
    return (
        "-- Salt okunur durum sorgusu.\n"
        + _SCHEMA_HEADER
        + _status_statement(account_id, digest)
        + "\n"
    )


def build_cleanup_sql(account_id: str, digest: str) -> str:
    """Yalnız istenen hesaba ait cihazı kalıcı emekliye ayıran SQL.

    `DELETE FROM devices` yalnız `digest` istenen `account_id`'ye aitse çalışır;
    özet `retired_device_digests` tablosuna taşınır ve bir daha kaydedilemez.
    Özet başka bir hesaba aitse hiçbir mutasyon yapılmaz ve o hesap devre dışı
    bırakılmaz. İstenen hesap yalnız hiç cihaz, grant, kullanım ve lease satırı
    yoksa devre dışı bırakılır. Geri alınamaz.
    """
    account_id = validate_account_id(account_id)
    digest = validate_digest(digest)
    a = _sql_text(account_id, validate_account_id)
    d = _sql_text(digest, validate_digest)
    return _SCHEMA_HEADER + f"""\
-- KALICI: yalnız istenen hesaba ait cihaz satırı silinir; özet bir daha
-- kaydedilemez. Başka hesabın cihazına dokunulmaz.
DELETE FROM devices WHERE digest = {d} AND account_id = {a};

UPDATE accounts
SET active = 0
WHERE account_id = {a}
  AND active = 1
  AND NOT EXISTS (
    SELECT 1 FROM devices WHERE digest = {d} AND account_id <> {a}
  )
  AND NOT EXISTS (SELECT 1 FROM devices WHERE account_id = {a})
  AND NOT EXISTS (SELECT 1 FROM grants WHERE account_id = {a})
  AND NOT EXISTS (SELECT 1 FROM account_usage WHERE account_id = {a})
  AND NOT EXISTS (SELECT 1 FROM account_lease WHERE account_id = {a});

SELECT
  CASE
    WHEN EXISTS (
      SELECT 1 FROM devices
      WHERE digest = {d} AND account_id = {a}
    )
      THEN 'device_present'
    WHEN EXISTS (SELECT 1 FROM devices WHERE digest = {d})
      THEN 'device_other_account'
    WHEN EXISTS (SELECT 1 FROM retired_device_digests WHERE digest = {d})
      THEN 'device_retired'
    ELSE 'device_absent'
  END AS cleanup_status,
  (SELECT active FROM accounts WHERE account_id = {a}) AS account_active;
"""


def build_audit_sql() -> str:
    """Askıda kalan cihazları eşleştirmek için salt okunur denetim SQL'i."""
    return _SCHEMA_HEADER + """\
-- Salt okunur denetim: özetler yalnız eşleştirme içindir.
SELECT
  (SELECT COUNT(*) FROM accounts) AS accounts_total,
  (SELECT COUNT(*) FROM devices) AS devices_total,
  (SELECT COUNT(*) FROM retired_device_digests) AS retired_total;

SELECT account_id, digest, revoked
FROM devices
ORDER BY account_id, digest;
"""


# --- Paket ve dosya -----------------------------------------------------


@dataclass(frozen=True)
class Provisioning:
    """Bir kez teslim edilen cihaz paketi (bearer ve profil repr dışında)."""

    account_id: str
    device_digest: str
    account: AccountLimits
    created_at: int
    bearer: str = field(repr=False)
    profile: dict[str, Any] = field(repr=False)

    def provision_sql(self) -> str:
        return build_provision_sql(self.account_id, self.device_digest, self.account)

    def status_sql(self) -> str:
        return build_status_sql(self.account_id, self.device_digest)

    def cleanup_sql(self) -> str:
        return build_cleanup_sql(self.account_id, self.device_digest)


def _validate_output_target(path: str | os.PathLike[str]) -> Path:
    target = Path(path)
    if not target.parent.is_dir():
        raise DeviceAdminError("çıktı üst dizini mevcut değil")
    if os.path.lexists(target):
        raise DeviceAdminError("çıktı dosyası zaten var")
    return target


def _bundle_document(item: Provisioning) -> dict[str, Any]:
    return {
        "version": BUNDLE_VERSION,
        "created_at": item.created_at,
        "account_id": item.account_id,
        "account": item.account.to_dict(),
        "device_digest": item.device_digest,
        "bearer": item.bearer,
        "profile": item.profile,
    }


def write_bundle(path: str | os.PathLike[str], item: Provisioning) -> None:
    """Paketi yalnız bir kez, sahibine özel (`0600`) olarak yazar."""
    if not isinstance(item, Provisioning):
        raise TypeError("item bir Provisioning olmalıdır")
    _validate_bundle_profile(item.profile, item.bearer)
    target = _validate_output_target(path)
    payload = (
        json.dumps(
            _bundle_document(item),
            sort_keys=True,
            indent=2,
            ensure_ascii=True,
        )
        + "\n"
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
        raise DeviceAdminError("çıktı dosyası zaten var") from exc
    except OSError as exc:
        raise DeviceAdminError("çıktı dosyası oluşturulamadı") from exc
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
        try:
            os.close(fd)
        finally:
            fd = -1
            try:
                os.unlink(target)
            except OSError:
                pass
        raise DeviceAdminError("çıktı dosyası yazılamadı") from exc
    finally:
        if fd >= 0:
            os.close(fd)


def _read_private_bytes(
    path: str | os.PathLike[str],
    *,
    label: str,
    max_bytes: int,
) -> bytes:
    # O_NONBLOCK: FIFO gibi düzenli olmayan hedeflerde açılış yazar beklemeden
    # döner; fstat hemen ardından düzenli dosya olmadığını reddeder.
    flags = (
        os.O_RDONLY
        | os.O_NOFOLLOW
        | getattr(os, "O_CLOEXEC", 0)
        | getattr(os, "O_NONBLOCK", 0)
    )
    try:
        fd = os.open(path, flags)
    except OSError as exc:
        raise DeviceAdminError(f"{label} okunamadı") from exc
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise DeviceAdminError(f"{label} düzenli bir dosya olmalıdır")
        if st.st_uid != os.geteuid():
            raise DeviceAdminError(f"{label} geçerli kullanıcıya ait olmalıdır")
        if st.st_mode & 0o077:
            raise DeviceAdminError(f"{label} yalnızca sahibine özel olmalıdır")
        if not st.st_mode & stat.S_IRUSR:
            raise DeviceAdminError(f"{label} okunabilir olmalıdır")
        if st.st_size > max_bytes:
            raise DeviceAdminError(f"{label} boyut sınırını aşıyor")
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
            raise DeviceAdminError(f"{label} boyut sınırını aşıyor")
        return data
    except OSError as exc:
        raise DeviceAdminError(f"{label} okunamadı") from exc
    finally:
        os.close(fd)


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise DeviceAdminError("pakette yinelenen JSON alanı var")
        result[key] = value
    return result


_POLICY_HOSTS = tuple(
    (plan, urlsplit(url).hostname)
    for plan, url in ((PLAN_FREE, FREE_DNS_URL), (PLAN_PREMIUM, PREMIUM_DNS_URL))
)


def _single_outbound(profile: dict[str, Any], tag: str) -> dict[str, Any]:
    outbounds = profile.get("outbounds")
    if not isinstance(outbounds, list):
        raise DeviceAdminError("paket profili gidenleri geçersiz")
    matches = [
        outbound
        for outbound in outbounds
        if isinstance(outbound, dict) and outbound.get("tag") == tag
    ]
    if len(matches) != 1:
        raise DeviceAdminError("paket profili gidenleri geçersiz")
    return matches[0]


def _remote_dns_server(profile: dict[str, Any]) -> dict[str, Any]:
    dns = profile.get("dns")
    if not isinstance(dns, dict):
        raise DeviceAdminError("paket profili DNS bölümü geçersiz")
    servers = dns.get("servers")
    if not isinstance(servers, list):
        raise DeviceAdminError("paket profili DNS bölümü geçersiz")
    matches = [
        server
        for server in servers
        if isinstance(server, dict) and server.get("tag") == "remote"
    ]
    if len(matches) != 1:
        raise DeviceAdminError("paket profili DNS bölümü geçersiz")
    return matches[0]


def _detect_policy_plan(remote_server: object) -> str:
    if isinstance(remote_server, str):
        for plan, host in _POLICY_HOSTS:
            if host is not None and remote_server == host:
                return plan
    raise DeviceAdminError(
        "paket profili bilinen bir plan politikasıyla uyuşmuyor"
    )


def _validate_bundle_profile(profile: dict[str, Any], bearer: str) -> None:
    """Profilin bearer, alan adı ve plan politikasıyla tutarlılığını doğrular.

    Hata mesajları bearer'ı yansıtmaz.
    """
    if not isinstance(profile, dict):
        raise DeviceAdminError("paket profili geçersiz")
    proxy = _single_outbound(profile, "proxy")
    try:
        domain = orbitlib.validate_domain(proxy.get("server"))
    except ValueError:
        raise DeviceAdminError("paket profili alan adı geçersiz") from None
    transport = proxy.get("transport")
    if not isinstance(transport, dict) or transport.get("type") != "ws":
        raise DeviceAdminError("paket profili taşıması geçersiz")
    headers = transport.get("headers")
    if not isinstance(headers, dict):
        raise DeviceAdminError("paket profili başlıkları geçersiz")
    if headers.get(orbitlib.AUTH_HEADER) != bearer:
        raise DeviceAdminError(
            "paket profilindeki belirteç bearer ile uyuşmuyor"
        )
    if headers.get("Host") != domain:
        raise DeviceAdminError("paket profili alan adıyla uyuşmuyor")
    if proxy.get("server_port") != 443:
        raise DeviceAdminError("paket profili bağlantı noktası geçersiz")
    tls = proxy.get("tls")
    if (
        not isinstance(tls, dict)
        or tls.get("enabled") is not True
        or tls.get("server_name") != domain
    ):
        raise DeviceAdminError("paket profili TLS alan adıyla uyuşmuyor")
    remote = _remote_dns_server(profile)
    plan = _detect_policy_plan(remote.get("server"))
    try:
        rendered = render_profile(plan, profile)
    except (ProfileCompatibilityError, UnknownPlanError):
        raise DeviceAdminError(
            "paket profili plan politikasıyla uyumlu değil"
        ) from None
    if rendered != profile:
        raise DeviceAdminError("paket profili plan politikasıyla uyumlu değil")


def parse_bundle(data: bytes) -> Provisioning:
    """Paket baytlarını katı biçimde doğrulanmış `Provisioning`e dönüştürür."""
    try:
        document = json.loads(
            data.decode("utf-8"),
            object_pairs_hook=_reject_duplicate_keys,
        )
    except DeviceAdminError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError):
        raise DeviceAdminError("paket geçerli JSON değil") from None
    if not isinstance(document, dict) or set(document) != _BUNDLE_KEYS:
        raise DeviceAdminError("paket alanları geçersiz")
    version = document["version"]
    if type(version) is not int or version != BUNDLE_VERSION:
        raise DeviceAdminError("paket sürümü desteklenmiyor")
    created_at = _checked_int(
        document["created_at"], "oluşturma zamanı", 0, MAX_SAFE_INTEGER
    )
    account_id = validate_account_id(document["account_id"])
    digest = validate_digest(document["device_digest"])
    bearer = validate_bearer(document["bearer"])
    if bearer_digest(bearer) != digest:
        raise DeviceAdminError("paket özeti bearer ile uyuşmuyor")
    account_raw = document["account"]
    if not isinstance(account_raw, dict) or set(account_raw) != _ACCOUNT_KEYS:
        raise DeviceAdminError("paket hesap limitleri geçersiz")
    account = AccountLimits(
        quota_bytes=account_raw["quota_bytes"],
        rate=account_raw["rate"],
        max_sessions=account_raw["max_sessions"],
        valid_until=account_raw["valid_until"],
    )
    profile = document["profile"]
    if not isinstance(profile, dict):
        raise DeviceAdminError("paket profili geçersiz")
    _validate_bundle_profile(profile, bearer)
    return Provisioning(
        account_id=account_id,
        device_digest=digest,
        account=account,
        created_at=created_at,
        bearer=bearer,
        profile=profile,
    )


def load_bundle(path: str | os.PathLike[str]) -> Provisioning:
    """Sahibine özel paket dosyasını okur ve doğrular."""
    data = _read_private_bytes(
        path,
        label="cihaz paketi",
        max_bytes=MAX_BUNDLE_BYTES,
    )
    return parse_bundle(data)


def _checked_exclude_ips(exclude_ips: Iterable[str]) -> tuple[str, ...]:
    """Issue için en az bir katı genel IPv4 dışlama adresi doğrular.

    İstemci kurucusu sunucunun genel IPv4 adresini alan adından kendisi
    çözebilir; çevrimdışı çalışan bu yönetici aracının güvenli bir tahmin
    kaynağı yoktur, bu yüzden adres açıkça istenir.
    """
    if isinstance(exclude_ips, (str, bytes)):
        raise DeviceAdminError("--exclude-ip tek tek verilmelidir")
    values = tuple(exclude_ips)
    if not values:
        raise DeviceAdminError(
            "en az bir --exclude-ip gerekli: istemci kurucusu sunucu IPv4 "
            "adresini kendisi çözebilir; çevrimdışı yönetici aracı güvenli "
            "biçimde tahmin edemez"
        )
    for value in values:
        try:
            orbitlib.validate_public_ipv4(value)
        except ValueError:
            raise DeviceAdminError(
                "--exclude-ip genel bir IPv4 adresi olmalıdır"
            ) from None
    return values


def provision(
    *,
    domain: str,
    out: str | os.PathLike[str],
    account_id: str | None = None,
    account: AccountLimits | None = None,
    plan: str | None = None,
    enable_udp: bool = False,
    exclude_ips: Iterable[str] = (),
    token_factory: Callable[[], str] = generate_bearer,
    now: int | None = None,
) -> Provisioning:
    """Cihaz paketini üretir, SQL'i doğrular ve paketi `0600` olarak yazar.

    Sıra bilinçlidir: dışlama adresleri, çıktı hedefi ve tüm SQL önce
    doğrulanır, paket en son yazılır. Böylece herhangi bir hata belirteç
    bırakmadan durur; paket yazıldıysa SQL aynı dosyadan yeniden üretilip
    güvenle uygulanabilir.
    """
    exclude_ips = _checked_exclude_ips(exclude_ips)
    _validate_output_target(out)
    if account_id is None:
        account_id = generate_account_id()
    account_id = validate_account_id(account_id)
    limits = AccountLimits() if account is None else account
    if not isinstance(limits, AccountLimits):
        raise TypeError("account bir AccountLimits olmalıdır")
    if not callable(token_factory):
        raise TypeError("token_factory çağrılabilir olmalıdır")
    bearer = validate_bearer(token_factory())
    digest = bearer_digest(bearer)
    profile = build_profile(
        domain=domain,
        bearer=bearer,
        plan=plan,
        exclude_ips=exclude_ips,
        enable_udp=enable_udp,
    )
    created_at = (
        int(time.time())
        if now is None
        else _checked_int(now, "oluşturma zamanı", 0, MAX_SAFE_INTEGER)
    )
    item = Provisioning(
        account_id=account_id,
        device_digest=digest,
        account=limits,
        created_at=created_at,
        bearer=bearer,
        profile=profile,
    )
    # SQL tamamen üretilip doğrulanmadan sır diske yazılmaz.
    item.provision_sql()
    item.status_sql()
    item.cleanup_sql()
    write_bundle(out, item)
    return item


# --- CLI ----------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="commercial.device_admin",
        description=(
            "Cihaz kapsamlı D1 beta operatör hazırlığı "
            "(yalnız device-prototype şeması)"
        ),
    )
    parser.add_argument(
        "--schema",
        required=True,
        choices=SCHEMA_CHOICES,
        help=(
            "hedef D1 şema sözleşmesi; yalnız 'device' "
            f"({SCHEMA_CONTRACT}); legacy control şeması desteklenmez"
        ),
    )
    sub = parser.add_subparsers(dest="command", required=True)

    issue = sub.add_parser(
        "issue",
        help="cihaz paketi üret ve hazırlık SQL'ini yaz",
    )
    issue.add_argument("--domain", required=True)
    issue.add_argument("--out", required=True)
    issue.add_argument("--account-id")
    issue.add_argument("--plan", choices=(PLAN_FREE, PLAN_PREMIUM))
    issue.add_argument(
        "--udp",
        action="store_true",
        help="istemci profilinde UDP pilotunu etkinleştir",
    )
    issue.add_argument(
        "--exclude-ip",
        action="append",
        default=[],
        metavar="PUBLIC_IPV4",
        help=(
            "TUN rota dışlamasına eklenecek genel IPv4; en az bir kez "
            "gerekli. İstemci kurucusu sunucu adresini kendisi çözebilir, "
            "çevrimdışı yönetici aracı güvenle tahmin edemez."
        ),
    )
    issue.add_argument("--quota-bytes", type=int, default=DEFAULT_QUOTA_BYTES)
    issue.add_argument("--rate", type=int, default=DEFAULT_RATE)
    issue.add_argument("--valid-until", type=int)

    sql = sub.add_parser("sql", help="paketten hazırlık SQL'ini yeniden üret")
    sql.add_argument("--bundle", required=True)

    status = sub.add_parser("status", help="paketten salt okunur durum SQL'i üret")
    status.add_argument("--bundle", required=True)

    cleanup = sub.add_parser(
        "cleanup",
        help="cihazı kalıcı emekliye ayıran SQL'i üret",
    )
    cleanup.add_argument("--bundle", required=True)
    cleanup.add_argument(
        "--confirm-retire",
        action="store_true",
        help="özetin kalıcı emekliye ayrılmasını onayla",
    )

    sub.add_parser("audit", help="salt okunur denetim SQL'i")
    return parser


def _run(args: argparse.Namespace, stdout: Any) -> None:
    if args.schema != SCHEMA_DEVICE:
        raise DeviceAdminError(
            "desteklenmeyen şema: yalnız --schema device kullanılabilir"
        )
    if args.command == "issue":
        item = provision(
            domain=args.domain,
            out=args.out,
            account_id=args.account_id,
            account=AccountLimits(
                quota_bytes=args.quota_bytes,
                rate=args.rate,
                valid_until=args.valid_until,
            ),
            plan=args.plan,
            enable_udp=args.udp,
            exclude_ips=args.exclude_ip,
        )
        stdout.write(item.provision_sql())
        return
    if args.command == "audit":
        stdout.write(build_audit_sql())
        return
    item = load_bundle(args.bundle)
    if args.command == "sql":
        stdout.write(item.provision_sql())
        return
    if args.command == "status":
        stdout.write(item.status_sql())
        return
    if args.command == "cleanup":
        if not args.confirm_retire:
            raise DeviceAdminError(
                "temizlik kalıcıdır: --confirm-retire gerekli"
            )
        stdout.write(item.cleanup_sql())
        return
    raise DeviceAdminError("bilinmeyen komut")


def main(
    argv: list[str] | None = None,
    *,
    stdout: Any = None,
    stderr: Any = None,
) -> int:
    """Operatör CLI giriş noktası; çıktı bearer içermez."""
    parser = _build_parser()
    args = parser.parse_args(argv)
    out = sys.stdout if stdout is None else stdout
    err = sys.stderr if stderr is None else stderr
    try:
        _run(args, out)
    except DeviceAdminError as exc:
        print(f"hata: {exc}", file=err)
        return 1
    except Exception:  # noqa: BLE001 - sır sızdırmadan genel hata
        print("hata: işlem tamamlanamadı", file=err)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
