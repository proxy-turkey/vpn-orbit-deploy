"""Plan başına saf DNS politikası.

Bu modül yalnızca standart kütüphaneyi kullanır; ağ, servis, veritabanı veya
kimlik doğrulama çağrısı yapmaz. Girdi olarak verilen plan, sunucu tarafındaki
güvenilir yetki (entitlement) katmanından gelmelidir; istemci kontrollü bir
değer bu modüle doğrudan aktarılmamalıdır. Modül yetkiyi doğrulamaz, yalnızca
sunucunun bildirdiği değeri katı biçimde bilinen planlara eşler.

Bilinmeyen planlar reddedilir; ücretsiz plana geri düşüş veya başka bir plana
yönlendirme yapılmaz. `filtered` yalnızca DNS uç noktasının reklam/izleme
filtrelemesi sunduğunu belirtir; bağımsız denetlenmiş gizlilik iddiası değildir.
Kotalar, faturalama ve abonelik kuralları bu modülün kapsamı dışındadır.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass
from types import MappingProxyType
from urllib.parse import urlsplit

PLAN_FREE = "free"
PLAN_PREMIUM = "premium"

# Yetki şeması/tele `max_sessions` alanını hâlâ zorunlu tuttuğu için kullanılan
# uyumluluk değeri. Bu bir ürün tavanı DEĞİLDİR: hesap başına eşzamanlı oturum
# sınırı uygulanmaz; kaynak güvenliği yalnızca Gateway'in global
# ``MAX_CONNECTIONS`` sınırıyla korunur. Değer gerçek bir sınır olarak
# yorumlanmamalıdır; yalnız şema alanını doldurur.
MAX_COMPAT_SESSIONS = 1_000_000

# Ücretsiz plan Cloudflare DoH uç noktasını kullanır; Hyaena'nın reklam/izleme
# filtreleyen uç noktası premium plana ayrılmıştır. Her iki planda da normal
# DNS sorguları tünel üzerinden HTTPS olarak taşınır.
FREE_DNS_URL = "https://cloudflare-dns.com/dns-query"
PREMIUM_DNS_URL = "https://vpn.hyaena.qzz.io/dns-query"


class UnknownPlanError(ValueError):
    """Sunucu yetki katmanının bildirdiği plan bilinen planlardan biri değil."""


@dataclass(frozen=True)
class DnsPolicy:
    """Değişmez DNS politikası; yalnızca HTTPS uç noktalarına izin verir."""

    url: str
    filtered: bool
    via_tunnel: bool

    def __post_init__(self) -> None:
        if not isinstance(self.url, str):
            raise TypeError("DNS URL must be a string")
        if not isinstance(self.filtered, bool):
            raise TypeError("filtered must be a bool")
        if not isinstance(self.via_tunnel, bool):
            raise TypeError("via_tunnel must be a bool")
        parsed = urlsplit(self.url)
        if (
            parsed.scheme != "https"
            or not parsed.hostname
            or parsed.username is not None
            or parsed.password is not None
            or parsed.port is not None
            or parsed.query
            or parsed.fragment
        ):
            raise ValueError("DNS URL must be a plain HTTPS endpoint")

    def to_dict(self) -> dict[str, object]:
        """JSON uyumlu, sabit anahtarlı taze bir sözlük döndürür."""
        return {
            "url": self.url,
            "filtered": self.filtered,
            "via_tunnel": self.via_tunnel,
        }


@dataclass(frozen=True)
class PlanPolicy:
    """Değişmez plan politikası; sunucu yetki planını ve DNS'ini taşır."""

    plan: str
    dns: DnsPolicy

    def __post_init__(self) -> None:
        if self.plan not in (PLAN_FREE, PLAN_PREMIUM):
            raise UnknownPlanError("unknown entitlement plan")
        if not isinstance(self.dns, DnsPolicy):
            raise TypeError("dns must be a DnsPolicy")

    def to_dict(self) -> dict[str, object]:
        """JSON uyumlu, sabit anahtarlı taze bir sözlük döndürür."""
        return {
            "plan": self.plan,
            "dns": self.dns.to_dict(),
        }


_POLICIES: Mapping[str, PlanPolicy] = MappingProxyType(
    {
        PLAN_FREE: PlanPolicy(
            plan=PLAN_FREE,
            dns=DnsPolicy(
                url=FREE_DNS_URL,
                filtered=False,
                via_tunnel=True,
            ),
        ),
        PLAN_PREMIUM: PlanPolicy(
            plan=PLAN_PREMIUM,
            dns=DnsPolicy(
                url=PREMIUM_DNS_URL,
                filtered=True,
                via_tunnel=True,
            ),
        ),
    }
)


def resolve_policy(server_entitlement_plan: str) -> PlanPolicy:
    """Sunucunun bildirdiği yetki planı için değişmez politikayı döndürür.

    `server_entitlement_plan` güvenilir sunucu tarafından üretilmiş olmalıdır;
    istemciden gelen ham değerler doğrudan buraya verilmemelidir. Yalnızca tam
    eşleşen `free` ve `premium` değerleri kabul edilir. Bilinmeyen, farklı
    yazım/büyüklük veya boşluk içeren değerler geri düşüş olmadan reddedilir.
    """
    if not isinstance(server_entitlement_plan, str):
        raise UnknownPlanError("unknown entitlement plan")
    try:
        return _POLICIES[server_entitlement_plan]
    except KeyError:
        raise UnknownPlanError("unknown entitlement plan") from None
