"""Versioned, peppered API-key hashing shared by authentication paths."""
from __future__ import annotations

import hashlib
import hmac
import os

_MIN_PEPPER_BYTES = 32
HASH_VERSION = "hmac-sha256-v1"
# The NUL terminator prevents ambiguous concatenation with future domain labels.
_DOMAIN = b"lucid-truth-audit:api-key:v1\x00"


def load_api_key_pepper(value: str | bytes | None = None) -> bytes:
    """Load and validate the dedicated persistent API-key pepper."""
    if value is None:
        value = os.environ.get("LTA_API_KEY_PEPPER")
    if isinstance(value, str):
        pepper = value.encode("utf-8")
    elif isinstance(value, bytes):
        pepper = value
    else:
        pepper = b""
    if len(pepper) < _MIN_PEPPER_BYTES:
        raise ValueError(
            "LTA_API_KEY_PEPPER is required and must contain at least 32 UTF-8 bytes"
        )
    return pepper


def hash_api_key(api_key: str, pepper: str | bytes | None = None) -> str:
    """Return the version-1 HMAC-SHA-256 digest for an API key."""
    if not isinstance(api_key, str) or not api_key.strip():
        raise ValueError("api_key must be a non-empty string")
    secret = load_api_key_pepper(pepper)
    # API keys are high-entropy machine credentials, not human-chosen passwords.
    # HMAC-SHA-256 with a separately protected 256-bit pepper is intentional here;
    # password KDFs are appropriate for low-entropy human passwords instead.
    return hmac.new(
        # codeql[py/weak-sensitive-data-hashing]
        secret, _DOMAIN + api_key.strip().encode("utf-8"), hashlib.sha256
    ).hexdigest()


def verify_api_key(
    api_key: str, expected_digest: str, pepper: str | bytes | None = None
) -> bool:
    """Verify a presented key using constant-time digest comparison."""
    if not isinstance(expected_digest, str) or len(expected_digest) != 64:
        return False
    try:
        actual = hash_api_key(api_key, pepper)
    except ValueError:
        return False
    return hmac.compare_digest(actual, expected_digest.lower())
