"""Sunucu yetkisine göre üretilmiş sing-box profilini işleyen saf katman.

Girdi profil, istemciden gelen güvenilmeyen bir belge değil, güvenilir biçimde
üretilmiş mevcut Flux Orbit istemci profilidir; bu modül rastgele bir profil
doğrulayıcısı değildir. Yalnızca normal DNS sorgularının doğru sunucuya
tünellenmesini güvenceye almak için dar ve kanonik DNS değişmezlerini denetler
ve uyumsuz profili yönlendirme yapmadan reddeder.

Çıktı, girdinin derin kopyasıdır. Yalnızca `remote` uygulama DNS sunucusunun
ana makinesi, TLS SNI'ı ve yolu plandan türetilen değerlerle değiştirilir.
Bootstrap DNS mevcut altyapı araması olarak birebir korunur; normal DNS
sorguları için doğrudan veya yedek DNS yolu açılmaz. Şablondaki diğer tüm
seçimler (yönlendirme kuralları, TCP/UDP ve IPv6 davranışı, gidenler, girişler)
değiştirilmeden taşınır.
"""

from __future__ import annotations

import copy
import ipaddress
from typing import Any
from urllib.parse import urlsplit

from commercial.policy import resolve_policy

_REMOTE_TAG = "remote"
_BOOTSTRAP_TAG = "bootstrap"
_BOOTSTRAP_KEYS = frozenset({"type", "tag", "server", "path", "tls", "detour"})
_REMOTE_KEYS = frozenset(
    {
        "type",
        "tag",
        "server",
        "path",
        "tls",
        "detour",
        "domain_resolver",
    }
)
_TLS_KEYS = frozenset({"enabled", "server_name"})
_REMOTE_RESOLVER = {"server": _BOOTSTRAP_TAG, "strategy": "ipv4_only"}


class ProfileCompatibilityError(ValueError):
    """Üretilmiş profil, kanonik DNS değişmezleriyle uyumlu değil."""


def _nonempty_str(value: object) -> bool:
    return isinstance(value, str) and bool(value)


def _canonical_tls(value: object) -> bool:
    if not isinstance(value, dict) or set(value) != _TLS_KEYS:
        return False
    return value.get("enabled") is True and _nonempty_str(value.get("server_name"))


def _canonical_bootstrap(server: dict[str, Any]) -> bool:
    if set(server) != _BOOTSTRAP_KEYS:
        return False
    if server.get("type") != "https" or server.get("tag") != _BOOTSTRAP_TAG:
        return False
    if server.get("detour") != "direct":
        return False
    path = server.get("path")
    if not _nonempty_str(path) or not path.startswith("/"):
        return False
    raw_server = server.get("server")
    if not isinstance(raw_server, str):
        return False
    try:
        address = ipaddress.ip_address(raw_server)
    except ValueError:
        return False
    if not isinstance(address, ipaddress.IPv4Address):
        return False
    return _canonical_tls(server.get("tls"))


def _canonical_remote(server: dict[str, Any]) -> bool:
    if set(server) != _REMOTE_KEYS:
        return False
    if server.get("type") != "https" or server.get("tag") != _REMOTE_TAG:
        return False
    # Normal uygulama DNS'i her planda proxy üzerinden tünellenir.
    if server.get("detour") != "proxy":
        return False
    if not _nonempty_str(server.get("server")):
        return False
    path = server.get("path")
    if not _nonempty_str(path) or not path.startswith("/"):
        return False
    if not _canonical_tls(server.get("tls")):
        return False
    resolver = server.get("domain_resolver")
    return isinstance(resolver, dict) and resolver == _REMOTE_RESOLVER


def render_profile(
    server_entitlement_plan: str,
    profile: dict[str, Any],
) -> dict[str, Any]:
    """Üretilmiş profilin derin kopyasında yalnızca uzak DNS ucunu plana uyarlar.

    `server_entitlement_plan` sunucu tarafından doğrulanmış yetki planı olmalıdır;
    istemciden gelen ham değer buraya verilmemelidir. Bilinmeyen plan reddedilir.
    `profile` güvenilir biçimde üretilmiş bir JSON nesnesi olmalıdır. Uyumsuz
    profiller `ProfileCompatibilityError` ile reddedilir; başka bir DNS yoluna
    veya bootstrap'a geri düşülmez.
    """
    policy = resolve_policy(server_entitlement_plan)
    if not isinstance(profile, dict):
        raise ProfileCompatibilityError("profile must be a JSON object")

    rendered = copy.deepcopy(profile)
    dns = rendered.get("dns")
    if not isinstance(dns, dict):
        raise ProfileCompatibilityError("profile DNS section is incompatible")
    servers = dns.get("servers")
    if not isinstance(servers, list):
        raise ProfileCompatibilityError("profile DNS servers are incompatible")

    remote: dict[str, Any] | None = None
    bootstrap: dict[str, Any] | None = None
    for server in servers:
        if not isinstance(server, dict):
            raise ProfileCompatibilityError("profile DNS server is incompatible")
        tag = server.get("tag")
        if tag == _REMOTE_TAG:
            if remote is not None:
                raise ProfileCompatibilityError("duplicate remote DNS server")
            remote = server
        elif tag == _BOOTSTRAP_TAG:
            if bootstrap is not None:
                raise ProfileCompatibilityError("duplicate bootstrap DNS server")
            bootstrap = server
        else:
            raise ProfileCompatibilityError("unexpected DNS server in profile")

    if remote is None or bootstrap is None or len(servers) != 2:
        raise ProfileCompatibilityError("profile DNS servers are incompatible")
    if not _canonical_bootstrap(bootstrap) or not _canonical_remote(remote):
        raise ProfileCompatibilityError("profile DNS servers are incompatible")
    if dns.get("final") != _REMOTE_TAG:
        raise ProfileCompatibilityError("profile DNS final must be remote")

    outbounds = rendered.get("outbounds")
    if not isinstance(outbounds, list):
        raise ProfileCompatibilityError("profile outbounds are incompatible")
    outbound_tags: set[str] = set()
    for outbound in outbounds:
        if not isinstance(outbound, dict) or not _nonempty_str(outbound.get("tag")):
            raise ProfileCompatibilityError("profile outbound is incompatible")
        outbound_tags.add(outbound["tag"])
    if not {"proxy", "direct"} <= outbound_tags:
        raise ProfileCompatibilityError("profile DNS detours are unavailable")

    parsed = urlsplit(policy.dns.url)
    host = parsed.hostname
    path = parsed.path
    if not host or not path:
        raise ProfileCompatibilityError("policy DNS endpoint is incomplete")

    remote["server"] = host
    remote["tls"]["server_name"] = host
    remote["path"] = path
    return rendered
