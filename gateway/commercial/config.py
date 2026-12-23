"""Self-contained sing-box server configuration for the commercial node.

The VMess/WebSocket inbound listens on loopback only; the gateway in front of
it performs token, plan, revocation and quota checks. Egress is TCP-only
unless a UDP guard port is supplied, in which case UDP is routed to the
loopback SOCKS5 UDP associate guard, which validates every destination.
"""

from __future__ import annotations

import ipaddress

SING_BOX_VERSION = "1.14.10"
RELEASE_URL = (
    "https://github.com/SagerNet/sing-box/releases/download/"
    f"v{SING_BOX_VERSION}/sing-box-{SING_BOX_VERSION}-linux-amd64.tar.gz"
)
ARCHIVE_SHA256 = "735c69efe07748af75f29ab5cb6c75b233980cc8591cb8439b037e2d1d1d00ef"
BINARY_SHA256 = "ad30edb02d7341fdadc7ec9d84e4a31206a001c6a6f99347bac3c3d1a18de39a"

WS_PATH = "/tunnel"
AUTH_HEADER = "X-Orbit-Auth"
# Public inner VMess user; not a secret because the inbound is loopback-only and
# the gateway is the only thing that can reach it. Worker env HYAENA_VMESS_UUID
# must be set to this exact value.
PUBLIC_VMESS_UUID = "5f2e8c1a-9b7d-4c3e-8a61-2d9f7b4c8e10"

# IANA IPv4 special-purpose ranges that cannot reach the public Internet.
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
# Everything outside global unicast IPv6 (2000::/3) plus special ranges inside.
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


def validate_loopback_listen(value: str) -> str:
    """Only loopback addresses may be used for the inner sing-box inbound."""
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        raise ValueError("listen address must be a loopback IP address") from None
    if not address.is_loopback:
        raise ValueError("listen address must be a loopback IP address")
    return str(address)


def build_server_config(
    listen: str, port: int, *, udp_guard_port: int | None = None
) -> dict:
    """Build the sing-box server config for the commercial node."""
    listen = validate_loopback_listen(listen)
    if isinstance(port, bool) or not isinstance(port, int) or not 1 <= port <= 65535:
        raise ValueError("port must be 1-65535")
    if udp_guard_port is not None and (
        isinstance(udp_guard_port, bool)
        or not isinstance(udp_guard_port, int)
        or not 1 <= udp_guard_port <= 65535
    ):
        raise ValueError("udp guard port must be 1-65535")
    if udp_guard_port == port:
        raise ValueError("udp guard port must differ from the vmess port")
    outbounds: list[dict] = [{"type": "direct", "tag": "direct"}]
    if udp_guard_port is not None:
        outbounds.append(
            {
                "type": "socks",
                "tag": "udp-guard",
                "server": "127.0.0.1",
                "server_port": udp_guard_port,
                "version": "5",
            }
        )
    if udp_guard_port is not None:
        udp_rule: dict = {
            "network": "udp",
            "action": "route",
            "outbound": "udp-guard",
        }
    else:
        udp_rule = {"network": "udp", "action": "reject"}
    return {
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
                "users": [
                    {"name": "hyaena", "uuid": PUBLIC_VMESS_UUID, "alterId": 0}
                ],
                "transport": {"type": "ws", "path": WS_PATH},
            }
        ],
        "outbounds": outbounds,
        "route": {
            "rules": [
                udp_rule,
                {"action": "resolve", "server": "local", "strategy": "prefer_ipv4"},
                {"ip_cidr": list(IPV6_DENY_CIDRS), "action": "reject"},
                {"ip_cidr": list(IPV4_DENY_CIDRS), "action": "reject"},
                {"ip_is_private": True, "action": "reject"},
                {"ip_cidr": list(METADATA_CIDRS), "action": "reject"},
                {"port": list(SMTP_PORTS), "action": "reject"},
            ],
            "final": "direct",
            "default_domain_resolver": "local",
        },
    }
