from __future__ import annotations
import os
from dataclasses import dataclass, field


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


@dataclass
class Settings:
    policy_dir: str = "./policy_packs"
    audit_db_url: str = "sqlite:///:memory:"
    redis_url: str = ""
    upstream_timeout_s: float = 10.0
    environment: str = "test"
    tenants: dict[str, TenantConfig] = field(default_factory=dict)

    def authenticate(self, token: str) -> TenantConfig | None:
        if not token:
            return None
        if token in self.tenants:
            return self.tenants[token]
        for tenant in self.tenants.values():
            if tenant.api_key == token:
                return tenant
        return None

    @classmethod
    def from_env(cls) -> Settings:
        default_key = os.getenv("LTA_DEFAULT_API_KEY", "test-guard-key")
        default_tenant = TenantConfig(
            tenant_id="default-tenant",
            api_key=default_key,
            role="admin",
            policy_pack=os.getenv("LTA_DEFAULT_POLICY", "default"),
            provider=os.getenv("LTA_DEFAULT_PROVIDER", "stub"),
            rate_limit_rpm=60,
        )
        return cls(
            policy_dir=os.getenv("LTA_POLICY_DIR", "./policy_packs"),
            audit_db_url=os.getenv("LTA_AUDIT_DB_URL", "sqlite:///:memory:"),
            redis_url=os.getenv("LTA_REDIS_URL", ""),
            environment=os.getenv("LTA_ENV", "test"),
            tenants={default_key: default_tenant},
        )

import hashlib as _hashlib
import hmac as _hmac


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
