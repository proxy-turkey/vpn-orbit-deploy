"""Flux Orbit için ortak, yalnızca standart kütüphaneye dayanan yardımcılar.

Sunucu ve istemci yapılandırmaları burada üretilir; böylece testler de
üretimle aynı yapılandırmayı doğrular. Gizli değerler burada saklanmaz.
"""

from __future__ import annotations

import ipaddress
import os
import re
from collections.abc import Iterable, Mapping

SING_BOX_VERSION = "1.14.10"
RELEASE_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/"
    f"v{SING_BOX_VERSION}/sing-box-{SING_BOX_VERSION}-linux-amd64.tar.gz"
)
ARCHIVE_SHA256 = "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef"
BINARY_SHA256 = "ad30edb02d7341fdadc7ec9d84e4a31206a001c6a6f99347bac3c3d1a18de39a"
ARCHIVE_MEMBER = f"sing-box-{SING_BOX_VERSION}-linux-amd64/sing-box"
ARCHIVE_LICENSE_MEMBER = f"sing-box-{SING_BOX_VERSION}-linux-amd64/LICENSE"

WS_PATH = "/tunnel"
AUTH_HEADER = "X-Orbit-Auth"
AUTH_TOKEN_PREFIX = "orbit-auth-v1"
MAX_AUTH_TOKEN_LENGTH = 4096
# Gateway arkasındaki iç VMess kullanıcısıdır; gizli değildir ve yalnızca
# loopback'teki ağ geçidi erişebildiği için tek başına erişim sağlamaz.
PUBLIC_VMESS_UUID = "7b0f5c1e-4c1a-4f0e-9f6d-2f7d9a6b3c58"
DEFAULT_PORT = 8080
HYAENA_DOH_HOST = "vpn.hyaena.qzz.io"
HYAENA_DOH_IP = "188.114.97.3"
DOH_PATH = "/dns-query"
# IANA IPv4 special-purpose: genel İnternet'e yönlendirilemeyen/ayrılmış aralıklar.
IPV4_DENY_CIDRS = [
    "0.0.0.0/8",
    "10.0.0.0/8",
    "100.64.0.0/10",
    "127.0.0.0/8",
    "169.254.0.0/16",
    "172.16.0.0/12",
    "192.0.0.0/24",
    "192.0.2.0/24",
    "192.88.99.0/24",
    "192.168.0.0/16",
    "198.18.0.0/15",
    "198.51.100.0/24",
    "203.0.113.0/24",
    "224.0.0.0/4",
    "240.0.0.0/4",
]
# Genel unicast IPv6 (2000::/3) dışındaki tüm hedefler ve 2000::/3 içindeki
# özel/ayrılmış aralıklar reddedilir; global IPv6 çıkışı serbesttir.
IPV6_DENY_CIDRS = [
    "::/3",
    "4000::/2",
    "8000::/1",
    "2001::/23",
    "2001:db8::/32",
    "3fff::/20",
    "2002::/16",
    "::ffff:0:0/96",
    "64:ff9b::/96",
]
METADATA_CIDRS = [
    "169.254.169.254/32",
    "169.254.170.2/32",
    "100.100.100.200/32",
    "fd00:ec2::254/128",
]
SMTP_PORTS = [25, 465, 587]

_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")
_IPV4_DENY_NETWORKS = tuple(
    ipaddress.ip_network(cidr) for cidr in IPV4_DENY_CIDRS
)


def validate_public_ipv4(value: str) -> str:
    """Genel İnternet'e yönlendirilebilen bir IPv4 adresini doğrular."""
    if not isinstance(value, str) or not value or value != value.strip():
        raise ValueError("adres genel bir IPv4 adresi olmalıdır")
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("adres genel bir IPv4 adresi olmalıdır") from exc
    if (
        not isinstance(address, ipaddress.IPv4Address)
        or not address.is_global
        or address.is_private
        or address.is_loopback
        or address.is_link_local
        or address.is_multicast
        or address.is_reserved
        or address.is_unspecified
        or any(address in network for network in _IPV4_DENY_NETWORKS)
    ):
        raise ValueError("adres genel bir IPv4 adresi olmalıdır")
    return str(address)


def _route_exclude_addresses(exclude_ips: Iterable[str]) -> list[str]:
    if isinstance(exclude_ips, (str, bytes)):
        raise ValueError("hariç tutulacak adresler bir liste olmalıdır")
    addresses = [f"{HYAENA_DOH_IP}/32"]
    seen = {HYAENA_DOH_IP}
    for raw in exclude_ips:
        address = validate_public_ipv4(raw)
        if address in seen:
            raise ValueError("yinelenen hariç tutulan IPv4 adresi")
        seen.add(address)
        addresses.append(f"{address}/32")
    return addresses


def validate_auth_token(token: str) -> str:
    """Belirtecin boş olmadığını, 4096 sınırını ve başlık-güvenliğini doğrular."""
    if (
        not isinstance(token, str)
        or not token
        or len(token) > MAX_AUTH_TOKEN_LENGTH
        or not token.isascii()
        or any(ord(ch) < 0x21 or ord(ch) > 0x7E for ch in token)
    ):
        raise ValueError("yetkilendirme belirteci biçimi geçersiz")
    return token


def validate_domain(value: str) -> str:
    """TLS SNI ve WS ana makinesi için katı, küçük harfli DNS adı doğrular."""
    if not isinstance(value, str) or not value:
        raise ValueError("domain boş olamaz")
    domain = value.lower()
    if len(domain) > 253:
        raise ValueError("domain en fazla 253 karakter olabilir")
    labels = domain.split(".")
    if len(labels) < 2:
        raise ValueError("domain en az iki etiketli tam bir ana makine adı olmalıdır")
    for label in labels:
        if not _LABEL_RE.fullmatch(label):
            raise ValueError("domain etiketleri yalnızca a-z, 0-9 ve ortada tire içerebilir")
    if len(labels[-1]) < 2 or labels[-1].isdigit():
        raise ValueError("domain geçerli bir üst düzey alan adıyla bitmelidir")
    try:
        ipaddress.ip_address(domain)
    except ValueError:
        return domain
    raise ValueError("domain bir IP adresi olmamalıdır")


def resolve_port(environ: Mapping[str, str] | None = None) -> int:
    """APP_PORT > PORT > 8080 sırasıyla dinleme portunu döndürür."""
    env = os.environ if environ is None else environ
    for name in ("APP_PORT", "PORT"):
        raw = env.get(name)
        if raw is None or raw == "":
            continue
        if not raw.isascii() or not raw.isdigit():
            raise ValueError(f"{name} 1-65535 arasında bir tam sayı olmalıdır")
        port = int(raw)
        if not 1 <= port <= 65535:
            raise ValueError(f"{name} 1-65535 arasında bir tam sayı olmalıdır")
        return port
    return DEFAULT_PORT


def validate_bind(value: str) -> str:
    """Sunucunun yalnızca geri döngü veya joker adresine bağlanmasına izin verir."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError as exc:
        raise ValueError("bind adresi geçerli bir IP adresi olmalıdır") from exc
    if not (address.is_loopback or address.is_unspecified):
        raise ValueError("bind adresi 127.0.0.1, 0.0.0.0, ::1 veya :: olmalıdır")
    return str(address)


def _doh_dns_server(
    tag: str, server: str, detour: str, domain_resolver: str | None = None
) -> dict:
    entry = {
        "type": "https",
        "tag": tag,
        "server": server,
        "path": DOH_PATH,
        "tls": {"enabled": True, "server_name": HYAENA_DOH_HOST},
        "detour": detour,
    }
    if domain_resolver is not None:
        entry["domain_resolver"] = {
            "server": domain_resolver,
            "strategy": "ipv4_only",
        }
    return entry


def build_server_config(
    uuid: str, listen: str, port: int, udp_guard_port: int | None = None
) -> dict:
    """TLS sonlandırıcı arkasında çalışan, TUN'suz VMess AEAD WS sunucusu.

    Varsayılan TCP-only'dir. `udp_guard_port` verilirse (deneysel UDP pilotu)
    tüm UDP, loopback'teki SOCKS5 UDP koruma sürecine yönlendirilir; doğrudan
    UDP çıkışı yoktur.
    """
    validate_bind(listen)
    if not 1 <= int(port) <= 65535:
        raise ValueError("port 1-65535 arasında olmalıdır")
    if udp_guard_port is not None:
        if (
            isinstance(udp_guard_port, bool)
            or not isinstance(udp_guard_port, int)
            or not 1 <= udp_guard_port <= 65535
        ):
            raise ValueError("udp_guard_port 1-65535 arasında bir tam sayı olmalıdır")
        if udp_guard_port == int(port):
            raise ValueError("udp_guard_port iç VMess portundan farklı olmalıdır")

    outbounds: list[dict] = [{"type": "direct", "tag": "direct"}]
    if udp_guard_port is None:
        udp_rule = {"network": "udp", "action": "reject"}
    else:
        outbounds.append(
            {
                "type": "socks",
                "tag": "udp-guard",
                "server": "127.0.0.1",
                "server_port": udp_guard_port,
                "version": "5",
                "network": "udp",
                # Koruma süreci ham SOCKS5 UDP datagramlarını kendisi doğrular.
                "udp_over_tcp": False,
            }
        )
        udp_rule = {
            "network": "udp",
            "action": "route",
            "outbound": "udp-guard",
        }

    return {
        # Üretimde tüm sunucu günlüğü kapalı: hedef adresler sızmasın.
        "log": {"disabled": True},
        "dns": {
            "servers": [{"type": "local", "tag": "local"}],
            "final": "local",
        },
        "inbounds": [
            {
                "type": "vmess",
                "tag": "vmess-in",
                "listen": listen,
                "listen_port": port,
                "users": [{"name": "orbit", "uuid": uuid, "alterId": 0}],
                "transport": {"type": "ws", "path": WS_PATH},
            }
        ],
        "outbounds": outbounds,
        "route": {
            "rules": [
                # Varsayılan olarak tüm UDP ilk kuralda reddedilir: hedefsiz/çoklu
                # paketli UDP hedefleri güvenilir biçimde denetlenemez. Deneysel
                # pilot açıksa UDP yalnızca udp-guard koruma sürecine yönlenir;
                # doğrudan UDP çıkışına geri düşüş yoktur. TCP kuralları aynıdır.
                udp_rule,
                # Alan adlarını önce IPv4 (A) olarak çöz, A yoksa IPv6 (AAAA)
                # kullan: sonraki IP kuralları hem çözülen hem de literal adreslere
                # uygulanır ve doğrudan çıkış aynı adresleri kullanır.
                {"action": "resolve", "server": "local", "strategy": "prefer_ipv4"},
                # Genel unicast IPv6 (2000::/3) dışındaki aralıklar ve 2000::/3
                # içindeki özel/ayrılmış aralıklar (dokümantasyon, 6to4, IPv4-eşlemeli,
                # NAT64 dahil) reddedilir; global IPv6 çıkışı serbesttir.
                {"ip_cidr": list(IPV6_DENY_CIDRS), "action": "reject"},
                # Genel olmayan/ayrılmış IPv4 aralıkları (CGNAT, 0/8, 192.0.0/24,
                # benchmark, dokümantasyon, multicast, reserved dahil) reddedilir.
                {"ip_cidr": list(IPV4_DENY_CIDRS), "action": "reject"},
                {"ip_is_private": True, "action": "reject"},
                {"ip_cidr": list(METADATA_CIDRS), "action": "reject"},
                {"port": list(SMTP_PORTS), "action": "reject"},
            ],
            "final": "direct",
            "default_domain_resolver": "local",
        },
    }


def build_client_config(
    domain: str,
    uuid: str,
    auth_token: str,
    exclude_ips: Iterable[str] = (),
    enable_udp: bool = False,
) -> dict:
    """Fedora 43 x86_64 için tam TUN'lu, DNS hijack'li VMess AEAD WS istemcisi.

    Varsayılan olarak DNS hijack'ten sonra kalan tüm UDP reddedilir. İsteğe bağlı
    `enable_udp=True` yalnızca bu UDP reddini kaldırır; DNS hijack ve IPv6 reddi
    korunur, VMess varsayılan UDP desteğini multiplex olmadan kullanır.
    """
    domain = validate_domain(domain)
    auth_token = validate_auth_token(auth_token)
    # Bootstrap DoH ve VMess sunucusunun IP'leri host policy routing'de TUN'a
    # yönlenmemelidir; route_exclude_address bu adresleri otomatik rotadan hariç tutar.
    route_exclude_address = _route_exclude_addresses(exclude_ips)
    # Bootstrap DoH TUN'a girmemelidir: auto_route + strict_route altında
    # detoursuz istek TUN'a yönlenir. Explicit direct outbound + routing_mark
    # fiziksel arayüze bağlanmayı sağlar; routing_mark onu boş direct outbound
    # olmaktan çıkarır (varsayılan arayüzü olmayan netns'te FATAL vermez).
    bootstrap = _doh_dns_server("bootstrap", HYAENA_DOH_IP, "direct")
    # Uzak DoH sunucusunun alan adı bootstrap üzerinden IPv4 olarak çözülür.
    remote = _doh_dns_server("remote", HYAENA_DOH_HOST, "proxy", "bootstrap")
    rules = [
        {"action": "sniff"},
        {"protocol": "dns", "action": "hijack-dns"},
        {"port": 53, "action": "hijack-dns"},
    ]
    if not enable_udp:
        # DNS hijack kurallarından hemen sonra kalan tüm UDP reddedilir;
        # böylece UDP QUIC/game/VoIP trafiği proxy'de zaman aşımına uğramaz.
        # Uygulama DNS'i yukarıda yakalanır; sing-box'un kendi DoH'u HTTPS/TCP,
        # VMess taşıması WS/TCP olduğundan bu kuraldan etkilenmez.
        rules.append({"network": "udp", "action": "reject"})
    # TUN IPv6 trafiğini yakalar; dışarı sızmak yerine burada reddedilir.
    rules.append({"ip_version": 6, "action": "reject"})
    return {
        "log": {"level": "warn", "timestamp": True},
        "dns": {
            "servers": [bootstrap, remote],
            "final": "remote",
            # IPv6 AAAA yanıtları istenmez; IPv6 hedefler ayrıca tünelde reddedilir.
            "strategy": "ipv4_only",
        },
        "inbounds": [
            {
                "type": "tun",
                "tag": "tun-in",
                "interface_name": "orbit0",
                # IPv6 adresi/rotası bilinçli olarak yoktur: Firefox gibi kendi
                # DoH'uyla AAAA alan tarayıcılar IPv6 bağlantısında RST yerine
                # anında başarısız olup IPv4'e düşer; IPv6 erişimi desteklenmez.
                "address": ["172.19.0.1/30"],
                "mtu": 9000,
                "dns_mode": "hijack",
                "auto_route": True,
                "strict_route": True,
                "route_exclude_address": route_exclude_address,
            }
        ],
        "outbounds": [
            {
                "type": "vmess",
                "tag": "proxy",
                "server": domain,
                "server_port": 443,
                "uuid": uuid,
                "security": "aes-128-gcm",
                "alter_id": 0,
                "tls": {
                    "enabled": True,
                    "server_name": domain,
                    "alpn": ["http/1.1"],
                },
                # Go WS istemcisi Host'a :443 ekler; Orbit kenarı bu biçimi
                # reddettiği için Host'u açıkça port olmadan göndeririz.
                "transport": {
                    "type": "ws",
                    "path": WS_PATH,
                    "headers": {"Host": domain, AUTH_HEADER: auth_token},
                },
                # Dinamik alan adı yalnızca doğrudan, şifreli ve IPv4 bootstrap ile çözülür.
                "domain_resolver": {"server": "bootstrap", "strategy": "ipv4_only"},
            },
            # Yalnızca bootstrap DoH tarafından kullanılır; normal trafik final=proxy'dir.
            {"type": "direct", "tag": "direct", "routing_mark": 233},
        ],
        "route": {
            "auto_detect_interface": True,
            "default_domain_resolver": {
                "server": "bootstrap",
                "strategy": "ipv4_only",
            },
            "rules": rules,
            "final": "proxy",
        },
    }
