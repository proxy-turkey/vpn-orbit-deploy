"""Flux Orbit asimetrik yetkilendirme belirteçleri ve açık anahtar yönetimi.

Sunucu yalnızca herkese açık Ed25519 anahtarlarını (`authorized_keys.json`)
kullanır. İstemci, cihazda kalan imzalama sırrıyla kısa/uzun ömürlü bir
`orbit-auth-v1` belirteci imzalar; belirteç yalnızca HTTP/WS el sıkışmasında
`X-Orbit-Auth` başlığıyla taşınır. Sır veya belirteç hiçbir zaman loglanmaz.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import math
import re
import secrets
import time
from collections.abc import Mapping
from dataclasses import dataclass
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

import orbitlib

TOKEN_PREFIX = orbitlib.AUTH_TOKEN_PREFIX
AUDIENCE = "flux-orbit-tunnel"
SUBJECT = "personal"
DEFAULT_KEY_ID = "personal-1"
DEFAULT_TTL_SECONDS = 365 * 24 * 60 * 60
MAX_TTL_SECONDS = 366 * 24 * 60 * 60
MAX_CLOCK_SKEW_SECONDS = 60
MAX_TOKEN_LENGTH = 4096
MAX_SECRET_LENGTH = 8192
MIN_SECRET_LENGTH = 32
MAX_KEY_FILE_BYTES = 64 * 1024
MAX_KEYS = 64

_KEY_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
_JTI_RE = re.compile(r"^[A-Za-z0-9._:-]{1,128}$")
_CLAIM_TEXT_RE = re.compile(r"^[\x21-\x7e]{1,128}$")
_HEX_RE = re.compile(r"^[0-9a-fA-F]+$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_CLAIM_KEYS = frozenset({"v", "kid", "aud", "sub", "iat", "exp", "jti"})
_KEY_FIELDS = frozenset({"id", "algorithm", "public_key"})
_KEY_FILE_FIELDS = frozenset({"version", "keys"})


class AuthError(ValueError):
    """Güvenli biçimde raporlanabilen, belirteç/anahtar doğrulama hatası."""


@dataclass(frozen=True)
class VerifiedToken:
    """İmzası ve talepleri doğrulanmış belirteç özeti (alan ve sözlük erişimi)."""

    kid: str
    sub: str
    aud: str
    iat: int
    exp: int
    jti: str

    def __getitem__(self, key: str) -> object:
        if key not in {"kid", "sub", "aud", "iat", "exp", "jti"}:
            raise KeyError(key)
        return getattr(self, key)

    def get(self, key: str, default: object = None) -> object:
        return getattr(self, key, default)

    def __contains__(self, key: object) -> bool:
        return key in {"kid", "sub", "aud", "iat", "exp", "jti"}

    def keys(self) -> tuple[str, ...]:
        return ("kid", "sub", "aud", "iat", "exp", "jti")

    def items(self) -> tuple[tuple[str, object], ...]:
        return tuple((key, getattr(self, key)) for key in self.keys())

    def values(self) -> tuple[object, ...]:
        return tuple(getattr(self, key) for key in self.keys())


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_decode(text: object, *, expected_len: int | None = None) -> bytes:
    if (
        not isinstance(text, str)
        or not text
        or len(text) > MAX_TOKEN_LENGTH
        or "=" in text
        or not _B64URL_RE.fullmatch(text)
    ):
        raise AuthError("geçersiz base64url kodlaması")
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.b64decode(padded.encode("ascii"), altchars=b"-_", validate=True)
    except (binascii.Error, ValueError):
        raise AuthError("geçersiz base64url kodlaması") from None
    if _b64url_encode(raw) != text:
        raise AuthError("kanonik olmayan base64url kodlaması")
    if expected_len is not None and len(raw) != expected_len:
        raise AuthError("geçersiz anahtar/anahtar imzası uzunluğu")
    return raw


def _reject_duplicate_keys(pairs: list[tuple[str, object]]) -> dict[str, object]:
    result: dict[str, object] = {}
    for key, value in pairs:
        if key in result:
            raise AuthError("yinelenen JSON alanı")
        result[key] = value
    return result


def _parse_json_object(data: bytes, *, label: str) -> dict[str, object]:
    try:
        parsed = json.loads(
            data.decode("utf-8"), object_pairs_hook=_reject_duplicate_keys
        )
    except AuthError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, ValueError):
        raise AuthError(f"{label} geçerli JSON değil") from None
    if not isinstance(parsed, dict):
        raise AuthError(f"{label} bir JSON nesnesi olmalıdır")
    return parsed


def _canonical_json(claims: Mapping[str, object]) -> bytes:
    return json.dumps(
        claims, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("ascii")


def _is_int(value: object) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _valid_claim_text(value: object) -> bool:
    return isinstance(value, str) and bool(_CLAIM_TEXT_RE.fullmatch(value))


def normalize_signing_secret(secret: str) -> str:
    """İstemci imzalama sırrını (en az 32, çift uzunlukta hex) doğrular."""
    if not isinstance(secret, str):
        raise ValueError("imzalama anahtarı metin olmalıdır")
    value = secret.strip()
    if not value:
        raise ValueError("imzalama anahtarı boş olamaz")
    if len(value) > MAX_SECRET_LENGTH:
        raise ValueError("imzalama anahtarı çok uzun")
    if (
        len(value) < MIN_SECRET_LENGTH
        or len(value) % 2 != 0
        or not _HEX_RE.fullmatch(value)
    ):
        raise ValueError(
            "imzalama anahtarı en az 32 karakter, çift uzunlukta hex olmalıdır"
        )
    return value.lower()


def derive_private_seed(secret: str) -> bytes:
    """Hex sırrın çözülmüş baytlarının SHA-256'sını Ed25519 tohumu olarak döndürür."""
    normalized = normalize_signing_secret(secret)
    try:
        decoded = bytes.fromhex(normalized)
    except ValueError:
        raise ValueError("imzalama anahtarı geçersiz hex") from None
    return hashlib.sha256(decoded).digest()


def _private_key(secret: str) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(derive_private_seed(secret))


def _public_raw(secret: str) -> bytes:
    return _private_key(secret).public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


def public_key_b64(secret: str) -> str:
    """İmzalama sırrından türetilen ham Ed25519 açık anahtarını base64url döndürür."""
    return _b64url_encode(_public_raw(secret))


def secret_matches_public_key(secret: str, public_key: Ed25519PublicKey) -> bool:
    """Sırrın türettiği açık anahtarın verilen açık anahtarla aynı olduğunu doğrular."""
    if not isinstance(public_key, Ed25519PublicKey):
        raise ValueError("açık anahtar Ed25519 olmalıdır")
    expected = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
    return hmac.compare_digest(_public_raw(secret), expected)


def _decode_public_key(value: object) -> Ed25519PublicKey:
    if not isinstance(value, str):
        raise AuthError("açık anahtar metin olmalıdır")
    upper = value.upper()
    if "PRIVATE" in upper or "BEGIN " in upper:
        raise AuthError("özel anahtar materyali kabul edilmez")
    raw = _b64url_decode(value, expected_len=32)
    try:
        return Ed25519PublicKey.from_public_bytes(raw)
    except ValueError:
        raise AuthError("geçersiz Ed25519 açık anahtarı") from None


def load_authorized_keys(path: str | Path) -> dict[str, Ed25519PublicKey]:
    """Yalnızca açık anahtar içeren `authorized_keys.json` dosyasını yükler.

    Özel anahtar alanlarını, bilinmeyen alanları, yinelenen kimlik/anahtarları,
    dolgulu veya yanlış uzunluktaki anahtarları reddeder.
    """
    key_path = Path(path)
    try:
        with key_path.open("rb") as handle:
            data = handle.read(MAX_KEY_FILE_BYTES + 1)
    except OSError:
        raise AuthError("yetkili anahtar dosyası okunamadı") from None
    if len(data) > MAX_KEY_FILE_BYTES:
        raise AuthError("yetkili anahtar dosyası çok büyük")
    document = _parse_json_object(data, label="yetkili anahtar dosyası")
    if set(document) != _KEY_FILE_FIELDS:
        if any(
            field.lower() in {"private", "private_key", "secret", "seed"}
            for field in document
        ):
            raise AuthError("özel anahtar materyali kabul edilmez")
        raise AuthError("yetkili anahtar dosyası beklenmeyen alan içeriyor")
    if not _is_int(document["version"]) or document["version"] != 1:
        raise AuthError("yetkili anahtar dosyası sürümü desteklenmiyor")
    entries = document["keys"]
    if not isinstance(entries, list) or not 1 <= len(entries) <= MAX_KEYS:
        raise AuthError("yetkili anahtar listesi geçersiz")
    keys: dict[str, Ed25519PublicKey] = {}
    seen_public: set[bytes] = set()
    for entry in entries:
        if not isinstance(entry, dict):
            raise AuthError("anahtar kaydı bir nesne olmalıdır")
        if set(entry) != _KEY_FIELDS:
            if any(
                field.lower() in {"private", "private_key", "secret", "seed"}
                for field in entry
            ):
                raise AuthError("özel anahtar materyali kabul edilmez")
            raise AuthError("anahtar kaydı beklenmeyen alan içeriyor")
        key_id = entry["id"]
        if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
            raise AuthError("anahtar kimliği geçersiz")
        if key_id in keys:
            raise AuthError("yinelenen anahtar kimliği")
        if entry["algorithm"] != "ed25519":
            raise AuthError("desteklenmeyen anahtar algoritması")
        public_key = _decode_public_key(entry["public_key"])
        raw = public_key.public_bytes(Encoding.Raw, PublicFormat.Raw)
        if raw in seen_public:
            raise AuthError("yinelenen açık anahtar")
        seen_public.add(raw)
        keys[key_id] = public_key
    return keys


def sign_token(
    secret: str,
    ttl_seconds: int = DEFAULT_TTL_SECONDS,
    now: int | float | None = None,
    *,
    key_id: str = DEFAULT_KEY_ID,
    audience: str = AUDIENCE,
    subject: str = SUBJECT,
    jti: str | None = None,
) -> str:
    """İmzalama sırrıyla `orbit-auth-v1.<payload>.<signature>` belirteci üretir."""
    if isinstance(ttl_seconds, bool) or not isinstance(ttl_seconds, int):
        raise ValueError("belirteç ömrü tam sayı olmalıdır")
    if not 1 <= ttl_seconds <= MAX_TTL_SECONDS:
        raise ValueError("belirteç ömrü 1 saniye ile 366 gün arasında olmalıdır")
    if now is None:
        timestamp = int(time.time())
    elif (
        isinstance(now, bool)
        or not isinstance(now, (int, float))
        or not math.isfinite(now)
    ):
        raise ValueError("geçersiz zaman damgası")
    else:
        timestamp = int(now)
    if timestamp < 0:
        raise ValueError("geçersiz zaman damgası")
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise ValueError("anahtar kimliği geçersiz")
    if not _valid_claim_text(audience) or not _valid_claim_text(subject):
        raise ValueError("belirteç kitle/konusu geçersiz")
    if jti is None:
        jti = secrets.token_urlsafe(18)
    if not isinstance(jti, str) or not _JTI_RE.fullmatch(jti):
        raise ValueError("belirteç kimliği geçersiz")
    claims = {
        "v": 1,
        "kid": key_id,
        "aud": audience,
        "sub": subject,
        "iat": timestamp,
        "exp": timestamp + ttl_seconds,
        "jti": jti,
    }
    payload_b64 = _b64url_encode(_canonical_json(claims))
    signing_input = f"{TOKEN_PREFIX}\n".encode("ascii") + payload_b64.encode("ascii")
    signature = _private_key(secret).sign(signing_input)
    token = f"{TOKEN_PREFIX}.{payload_b64}.{_b64url_encode(signature)}"
    if len(token) > MAX_TOKEN_LENGTH:
        raise ValueError("belirteç izin verilen uzunluğu aşıyor")
    return token


def verify_token(
    token: str,
    keys: Mapping[str, Ed25519PublicKey],
    now: int | float | None = None,
) -> VerifiedToken:
    """Belirtecin biçimini, imzasını ve taleplerini katı biçimde doğrular."""
    if not isinstance(token, str) or not token or len(token) > MAX_TOKEN_LENGTH:
        raise AuthError("geçersiz yetkilendirme belirteci")
    if not token.isascii() or any(ord(ch) <= 0x20 or ord(ch) == 0x7F for ch in token):
        raise AuthError("geçersiz yetkilendirme belirteci")
    parts = token.split(".")
    if len(parts) != 3 or parts[0] != TOKEN_PREFIX:
        raise AuthError("geçersiz yetkilendirme belirteci")
    payload_b64, signature_b64 = parts[1], parts[2]
    if not payload_b64 or not signature_b64:
        raise AuthError("geçersiz yetkilendirme belirteci")
    payload_bytes = _b64url_decode(payload_b64)
    signature = _b64url_decode(signature_b64, expected_len=64)
    claims = _parse_json_object(payload_bytes, label="belirteç yükü")
    if _canonical_json(claims) != payload_bytes:
        raise AuthError("belirteç yükü kanonik JSON değil")
    if set(claims) != _CLAIM_KEYS:
        raise AuthError("belirteç talepleri beklenen alanlarla sınırlı değil")
    version = claims["v"]
    key_id = claims["kid"]
    audience = claims["aud"]
    subject = claims["sub"]
    issued_at = claims["iat"]
    expires_at = claims["exp"]
    token_id = claims["jti"]
    if not _is_int(version) or version != 1:
        raise AuthError("belirteç sürümü desteklenmiyor")
    if not isinstance(key_id, str) or not _KEY_ID_RE.fullmatch(key_id):
        raise AuthError("belirteç anahtar kimliği geçersiz")
    if not _valid_claim_text(audience) or not _valid_claim_text(subject):
        raise AuthError("belirteç kitle/konusu geçersiz")
    if not _is_int(issued_at) or not _is_int(expires_at) or issued_at < 0:
        raise AuthError("belirteç zaman damgaları geçersiz")
    if not isinstance(token_id, str) or not _JTI_RE.fullmatch(token_id):
        raise AuthError("belirteç kimliği geçersiz")
    if expires_at <= issued_at or expires_at - issued_at > MAX_TTL_SECONDS:
        raise AuthError("belirteç ömrü geçersiz")
    if not isinstance(keys, Mapping) or key_id not in keys:
        raise AuthError("yetkisiz anahtar kimliği")
    public_key = keys[key_id]
    if not isinstance(public_key, Ed25519PublicKey):
        raise AuthError("yetkili anahtar Ed25519 değil")
    signing_input = f"{TOKEN_PREFIX}\n".encode("ascii") + payload_b64.encode("ascii")
    try:
        public_key.verify(signature, signing_input)
    except InvalidSignature:
        raise AuthError("belirteç imzası doğrulanamadı") from None
    if audience != AUDIENCE:
        raise AuthError("belirteç kitlesi geçersiz")
    if subject != SUBJECT:
        raise AuthError("belirteç konusu geçersiz")
    if now is None:
        timestamp = int(time.time())
    elif (
        isinstance(now, bool)
        or not isinstance(now, (int, float))
        or not math.isfinite(now)
    ):
        raise ValueError("geçersiz zaman damgası")
    else:
        timestamp = int(now)
    if issued_at - timestamp > MAX_CLOCK_SKEW_SECONDS:
        raise AuthError("belirteç henüz geçerli değil")
    if timestamp - expires_at > MAX_CLOCK_SKEW_SECONDS:
        raise AuthError("belirtecin süresi dolmuş")
    return VerifiedToken(
        kid=key_id,
        sub=subject,
        aud=audience,
        iat=issued_at,
        exp=expires_at,
        jti=token_id,
    )
