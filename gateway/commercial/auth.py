"""Verification of ``hyaena-auth-v1`` device tokens.

The Worker control plane signs a canonical JSON payload with an Ed25519
private key. The gateway only ever holds the matching public keys. A token is
accepted only when its prefix, base64url encoding, JSON payload, claim set,
claim formats, key id, signature and validity window are all exact.

No token, payload or key material is ever logged by this module.
"""

from __future__ import annotations

import base64
import binascii
import json
import math
import re
import time
from collections.abc import Mapping
from dataclasses import dataclass

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

TOKEN_PREFIX = "hyaena-auth-v1"
MAX_TOKEN_LENGTH = 4096
MAX_CLOCK_SKEW_SECONDS = 60

_CLAIM_KEYS = frozenset({"v", "kid", "sub", "acct", "plan", "iat", "exp", "jti"})
_SUB_RE = re.compile(r"^dev_[0-9a-f]{16}$")
_ACCT_RE = re.compile(r"^acct_[0-9a-f]{16}$")
_JTI_RE = re.compile(r"^[0-9a-f]{16}$")
_PLANS = frozenset({"free", "premium"})
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")


class AuthError(ValueError):
    """A token or key failed validation; the message is safe to report."""


@dataclass(frozen=True)
class Claims:
    """Immutable, fully verified token claims."""

    v: int
    kid: str
    sub: str
    acct: str
    plan: str
    iat: int
    exp: int
    jti: str


def b64url_encode(data: bytes) -> str:
    """Encode bytes as unpadded base64url (ASCII)."""
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: object, *, expected_len: int | None = None) -> bytes:
    """Decode strict, canonical, unpadded base64url text."""
    if (
        not isinstance(text, str)
        or not text
        or len(text) > MAX_TOKEN_LENGTH
        or "=" in text
        or not _B64URL_RE.fullmatch(text)
    ):
        raise AuthError("invalid base64url encoding")
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise AuthError("invalid base64url encoding") from None
    if b64url_encode(raw) != text:
        raise AuthError("non-canonical base64url encoding")
    if expected_len is not None and len(raw) != expected_len:
        raise AuthError("invalid decoded length")
    return raw


def reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    """``object_pairs_hook`` that rejects duplicate JSON object keys."""
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise AuthError("duplicate JSON field")
        result[key] = value
    return result


def parse_json_object(data: bytes, *, label: str) -> dict[str, object]:
    """Parse a UTF-8 JSON object, rejecting duplicate keys."""
    try:
        parsed = json.loads(
            data.decode("utf-8"), object_pairs_hook=reject_duplicate_keys
        )
    except AuthError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise AuthError(f"{label} is not valid JSON") from None
    if not isinstance(parsed, dict):
        raise AuthError(f"{label} must be a JSON object")
    return parsed


def canonical_json(value: object) -> bytes:
    """Canonical ASCII JSON: sorted keys, compact separators."""
    return json.dumps(
        value, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _timestamp(now: int | float | None) -> int:
    if now is None:
        return int(time.time())
    if isinstance(now, bool) or not isinstance(now, (int, float)) or not math.isfinite(now):
        raise ValueError("invalid timestamp")
    return int(now)


def _valid_token_text(token: object) -> bool:
    return (
        isinstance(token, str)
        and bool(token)
        and len(token) <= MAX_TOKEN_LENGTH
        and token.isascii()
        and all(0x21 <= ord(ch) <= 0x7E for ch in token)
    )


def verify_token(
    token: str,
    keys: Mapping[str, Ed25519PublicKey],
    now: int | float | None = None,
) -> Claims:
    """Verify a ``hyaena-auth-v1`` token and return its immutable claims.

    Raises :class:`AuthError` for any deviation from the contract and
    ``ValueError`` for an invalid ``now`` argument.
    """
    timestamp = _timestamp(now)
    if not _valid_token_text(token):
        raise AuthError("invalid authorization token")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        raise AuthError("invalid authorization token")
    payload_b64, signature_b64 = parts[1], parts[2]
    if not payload_b64 or not signature_b64:
        raise AuthError("invalid authorization token")
    payload_bytes = b64url_decode(payload_b64)
    signature = b64url_decode(signature_b64, expected_len=64)
    claims = parse_json_object(payload_bytes, label="token payload")
    if canonical_json(claims) != payload_bytes:
        raise AuthError("token payload is not canonical JSON")
    if set(claims) != _CLAIM_KEYS:
        raise AuthError("token claims do not match the contract")
    version = claims["v"]
    key_id = claims["kid"]
    subject = claims["sub"]
    account = claims["acct"]
    plan = claims["plan"]
    issued_at = claims["iat"]
    expires_at = claims["exp"]
    token_id = claims["jti"]
    if not _is_int(version) or version != 1:
        raise AuthError("unsupported token version")
    if not _is_int(issued_at) or not _is_int(expires_at):
        raise AuthError("invalid token timestamps")
    if issued_at < 0 or expires_at < 0:
        raise AuthError("invalid token timestamps")
    if not isinstance(subject, str) or not _SUB_RE.fullmatch(subject):
        raise AuthError("invalid token subject")
    if not isinstance(account, str) or not _ACCT_RE.fullmatch(account):
        raise AuthError("invalid token account")
    if not isinstance(plan, str) or plan not in _PLANS:
        raise AuthError("invalid token plan")
    if not isinstance(token_id, str) or not _JTI_RE.fullmatch(token_id):
        raise AuthError("invalid token id")
    if not isinstance(keys, Mapping) or not isinstance(key_id, str) or key_id not in keys:
        raise AuthError("unknown token key id")
    public_key = keys[key_id]
    if not isinstance(public_key, Ed25519PublicKey):
        raise AuthError("token key is not Ed25519")
    signing_input = TOKEN_PREFIX.encode("ascii") + b"\n" + payload_b64.encode("ascii")
    try:
        public_key.verify(signature, signing_input)
    except InvalidSignature:
        raise AuthError("token signature verification failed") from None
    if issued_at > timestamp + MAX_CLOCK_SKEW_SECONDS:
        raise AuthError("token is not valid yet")
    if expires_at <= timestamp - MAX_CLOCK_SKEW_SECONDS:
        raise AuthError("token has expired")
    return Claims(
        v=version,
        kid=key_id,
        sub=subject,
        acct=account,
        plan=plan,
        iat=issued_at,
        exp=expires_at,
        jti=token_id,
    )
