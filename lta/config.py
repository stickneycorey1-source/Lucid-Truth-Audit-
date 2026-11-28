from __future__ import annotations

from dataclasses import dataclass, field
import hashlib as _hashlib
import hmac as _hmac
import json
import os
from typing import Any


@dataclass
class TenantConfig:
    tenant_id: str = "default-tenant"
    api_key: str = "test-guard-key"
    role: str = "admin"
    policy_pack: str = "default"
    provider: str = "stub"
    rate_limit_rpm: int = 60
    rate_limit_per_minute: int = 60
    metadata: dict[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.rate_limit_rpm != 60 and self.rate_limit_per_minute == 60:
            self.rate_limit_per_minute = self.rate_limit_rpm
        elif self.rate_limit_per_minute != 60 and self.rate_limit_rpm == 60:
            self.rate_limit_rpm = self.rate_limit_per_minute


def _parse_tenants_json(raw_json: str, *, default_policy: str, default_provider: str) -> dict[str, TenantConfig]:
    tenants: dict[str, TenantConfig] = {}
    raw = (raw_json or "").strip()
    if not raw:
        return tenants

    try:
        parsed = json.loads(raw)
    except Exception:
        return tenants

    def _entry_to_config(entry: Any, fallback_id: str = "default-tenant", fallback_key: str = "") -> TenantConfig | None:
        if isinstance(entry, str):
            key = entry.strip()
            if not key:
                return None
            return TenantConfig(
                tenant_id=fallback_id,
                api_key=key,
                role="admin",
                policy_pack=default_policy,
                provider=default_provider,
                rate_limit_rpm=60,
            )
        if not isinstance(entry, dict):
            return None

        key = str(entry.get("api_key") or entry.get("key") or fallback_key or "").strip()
        if not key:
            return None
        tid = str(entry.get("tenant_id") or entry.get("id") or fallback_id or "default-tenant").strip()
        role = str(entry.get("role") or "admin").strip()
        pack = str(entry.get("policy_pack") or entry.get("policy") or default_policy).strip()
        prov = str(entry.get("provider") or default_provider).strip()
        rpm_raw = entry.get("rate_limit_rpm", entry.get("rate_limit_per_minute", 60))
        try:
            rpm = int(rpm_raw)
        except (TypeError, ValueError):
            rpm = 60
        meta = entry.get("metadata") if isinstance(entry.get("metadata"), dict) else {}
        return TenantConfig(
            tenant_id=tid,
            api_key=key,
            role=role,
            policy_pack=pack,
            provider=prov,
            rate_limit_rpm=rpm,
            rate_limit_per_minute=rpm,
            metadata={str(k): str(v) for k, v in meta.items()},
        )

    if isinstance(parsed, list):
        for idx, item in enumerate(parsed):
            cfg = _entry_to_config(item, fallback_id=f"tenant-{idx}")
            if cfg is not None:
                tenants[cfg.api_key] = cfg
    elif isinstance(parsed, dict):
        for k, v in parsed.items():
            key_str = str(k).strip()
            cfg = _entry_to_config(v, fallback_id=key_str, fallback_key=key_str)
            if cfg is not None:
                tenants[cfg.api_key] = cfg

    return tenants


@dataclass
class Settings:
    policy_dir: str = "./policy_packs"
    audit_db_url: str = "sqlite:///:memory:"
    redis_url: str = ""
    upstream_timeout_s: float = 10.0
    environment: str = "test"
    default_provider: str = "stub"
    default_api_key: str = "test-guard-key"
    tenants: dict[str, TenantConfig] = field(default_factory=dict)

    def authenticate(self, token: str) -> TenantConfig | None:
        if not token:
            return None
        clean_token = token.strip()
        if clean_token in self.tenants:
            return self.tenants[clean_token]
        for tenant in self.tenants.values():
            if tenant.api_key == clean_token:
                return tenant
        return None

    @classmethod
    def from_env(cls) -> Settings:
        default_key = os.getenv("LTA_DEFAULT_API_KEY", "test-guard-key").strip()
        default_policy = os.getenv("LTA_DEFAULT_POLICY", "default").strip()
        default_provider = os.getenv("LTA_DEFAULT_PROVIDER", "stub").strip()

        tenants = _parse_tenants_json(
            os.getenv("LTA_TENANTS_JSON", ""),
            default_policy=default_policy,
            default_provider=default_provider,
        )

        if not tenants and default_key:
            default_tenant = TenantConfig(
                tenant_id="default-tenant",
                api_key=default_key,
                role="admin",
                policy_pack=default_policy,
                provider=default_provider,
                rate_limit_rpm=60,
            )
            tenants[default_key] = default_tenant

        return cls(
            policy_dir=os.getenv("LTA_POLICY_DIR", "./policy_packs"),
            audit_db_url=os.getenv("LTA_AUDIT_DB_URL", "sqlite:///:memory:"),
            redis_url=os.getenv("LTA_REDIS_URL", ""),
            environment=os.getenv("LTA_ENV", "test"),
            default_provider=default_provider,
            default_api_key=default_key,
            tenants=tenants,
        )


def hash_api_key(api_key: str, *, salt: str = "", iterations: int = 100_000) -> str:
    """Return a deterministic hex digest for an API key without storing raw keys."""
    if not isinstance(api_key, str) or not api_key:
        raise ValueError("api_key must be a non-empty string")
    if salt:
        dk = _hashlib.pbkdf2_hmac(
            "sha256",
            api_key.encode("utf-8"),
            salt.encode("utf-8"),
            max(1, iterations),
        )
        return dk.hex()
    return _hashlib.sha256(api_key.encode("utf-8")).hexdigest()


def verify_api_key_hash(
    api_key: str,
    expected_hex: str,
    *,
    salt: str = "",
    iterations: int = 100_000,
) -> bool:
    actual = hash_api_key(api_key, salt=salt, iterations=iterations)
    return _hmac.compare_digest(actual, expected_hex)
