from __future__ import annotations

import hashlib
import hmac
import os
import secrets

_PROCESS_EPHEMERAL_KEY = secrets.token_bytes(32)

def _digest_key() -> bytes:
    configured = (os.environ.get("LUCID_DIGEST_SECRET") or os.environ.get("LUCID_AUDIT_API_KEY") or os.environ.get("LTA_TENANT_KEYS") or "").strip()
    if configured:
        return configured.encode("utf-8")
    return _PROCESS_EPHEMERAL_KEY

def keyed_digest(value: str, domain: str) -> str:
    key = _digest_key()
    domain_key = hmac.new(key, domain.encode("utf-8"), hashlib.sha256).digest()
    return hmac.new(domain_key, value.encode("utf-8"), hashlib.sha256).hexdigest()
