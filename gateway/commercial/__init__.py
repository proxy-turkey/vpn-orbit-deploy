"""Hyaena Commercial gateway data plane.

Standalone Python 3 package (standard library + ``cryptography``) that runs
behind the Orbit TLS terminator. It verifies short-lived Ed25519 device
tokens, enforces the free-plan byte quota, relays WebSocket traffic to the
loopback sing-box backend and, optionally, guards UDP through a loopback
SOCKS5 UDP associate proxy.
"""

__all__ = ["auth", "config", "gateway", "keyring", "launch", "state", "udp_guard"]
