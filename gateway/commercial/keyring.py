"""Strict loading of the public token-verification keyring.

The file contains public keys only::

    {"version":1,"keys":[{"id":"commercial-1","algorithm":"ed25519",
                          "public_key":"<b64url 32 bytes>"}]}

Unknown fields, private/seed material, duplicate ids or keys and non-canonical
or wrongly sized public keys are rejected.
"""

from __future__ import annotations

import re
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

from .auth import AuthError, b64url_decode, parse_json_object

MAX_KEY_FILE_BYTES = 64 * 1024
MAX_KEYS = 64

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_KEY_FIELDS = frozenset({"id", "algorithm", "public_key"})
_FILE_FIELDS = frozenset({"version", "keys"})
_PRIVATE_HINTS = frozenset({"private", "private_key", "secret", "seed"})


def _reject_private_fields(fields: object) -> None:
    if isinstance(fields, dict) and any(
        field.lower() in _PRIVATE_HINTS for field in fields
    ):
        raise AuthError("private key material is not accepted")


def load_public_keys(path: str | Path) -> dict[str, Ed25519PublicKey]:
    """Load and validate a public keyring, keyed by key id."""
    key_path = Path(path)
    try:
        with key_path.open("rb") as handle:
            data = handle.read(MAX_KEY_FILE_BYTES + 1)
    except OSError:
        raise AuthError("public key file could not be read") from None
    if len(data) > MAX_KEY_FILE_BYTES:
        raise AuthError("public key file is too large")
    document = parse_json_object(data, label="public key file")
    if set(document) != _FILE_FIELDS:
        _reject_private_fields(document)
        raise AuthError("public key file contains unexpected fields")
    version = document["version"]
    if not isinstance(version, int) or isinstance(version, bool) or version != 1:
        raise AuthError("unsupported public key file version")
    entries = document["keys"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_KEYS:
        raise AuthError("public key list is invalid")
    keys: dict[str, Ed25519PublicKey] = {}
    seen_public: set[bytes] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise AuthError("public key entry must be an object")
        if set(entry) != _KEY_FIELDS:
            _reject_private_fields(entry)
            raise AuthError("public key entry contains unexpected fields")
        key_id = entry["id"]
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            raise AuthError("invalid key id")
        if key_id in keys:
            raise AuthError("duplicate key id")
        if entry["algorithm"] != "ed25519":
            raise AuthError("unsupported key algorithm")
        raw = b64url_decode(entry["public_key"], expected_len=32)
        try:
            public_key = Ed25519PublicKey.from_public_bytes(raw)
        except ValueError:
            raise AuthError("invalid Ed25519 public key") from None
        encoded = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        if encoded in seen_public:
            raise AuthError("duplicate public key")
        seen_public.add(encoded)
        keys[key_id] = public_key
    return keys
