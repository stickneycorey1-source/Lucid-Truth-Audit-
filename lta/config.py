from __future__ import annotations

from dataclasses import dataclass, field
import hashlib
import json
import math
import os
import re
from typing import Any, Dict, Optional

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")


def hash_api_key(api_key: str) -> str:
    return hashlib.sha256(api_key.strip().encode("utf-8")).hexdigest()


def _validate_positive_int(value: Any, field_name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{field_name} must be a positive integer >= 1")
    return value


def _validate_finite_positive_float(value: Any, field_name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{field_name} must be a finite number > 0")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be a finite number > 0") from exc
    if not math.isfinite(num) or num <= 0.0:
        raise ValueError(f"{field_name} must be a finite number > 0")
    return num

_SHA256_HEX_RE = re.compile(r"^[0-9a-f]{64}$")


def _require_pos_int(value: Any, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer >= 1")
    return value


def _require_finite_pos_float(value: Any, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number > 0")
    try:
        num = float(value)
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number > 0") from exc
    if not math.isfinite(num) or num <= 0.0:
        raise ValueError(f"{name} must be a finite number > 0")
    return num


@dataclass
class TenantConfig:
    tenant_id: str = "default-tenant"
    key_hash: str = field(default="", repr=False)
    api_key: Optional[str] = field(default=None, repr=False)
    role: str = "client"
    policy_pack: str = "general_enterprise"
    provider: str = "mock"
    upstream_model: str = "gpt-4o-mini"
    rate_limit_rpm: int = 60
    rate_limit_per_minute: Optional[int] = None
    metadata: Dict[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not isinstance(self.tenant_id, str) or not self.tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")
        self.tenant_id = self.tenant_id.strip()
        self.role = str(self.role or "client").strip().lower()

        if (not self.key_hash) and isinstance(self.api_key, str) and self.api_key.strip():
            self.key_hash = hash_api_key(self.api_key)

        if not isinstance(self.key_hash, str):
            raise ValueError("key_hash must be a 64-character lowercase hex SHA-256 digest")
        normalized_hash = self.key_hash.strip().lower()
        if not _HEX64_RE.match(normalized_hash):
            raise ValueError("key_hash must be a 64-character hex SHA-256 digest")
        self.key_hash = normalized_hash

        if self.rate_limit_per_minute is not None and self.rate_limit_rpm == 60:
            self.rate_limit_rpm = self.rate_limit_per_minute
        if self.provider.strip().lower() == "gemini" and (self.upstream_model or "").strip().lower() in {"", "gpt-4o-mini"}:
            self.upstream_model = os.environ.get("LTA_GEMINI_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        self.rate_limit_rpm = _validate_positive_int(self.rate_limit_rpm, "rate_limit_rpm")
        self.rate_limit_per_minute = self.rate_limit_rpm


@dataclass
class Settings:
    policy_dir: str = "./policy_packs"
    audit_db_url: str = "sqlite:///./lucid_audit_ledger.db"
    redis_url: Optional[str] = ""
    upstream_timeout_s: float = 10.0
    environment: str = "production"
    default_provider: str = "mock"
    tenants: Dict[str, TenantConfig] = field(default_factory=dict)
    trusted_proxy_hops: int = 0
    hmac_audit_db_path: str = ""
    audit_hmac_key: Optional[bytes] = None
    audit_verify_ttl_sec: float = 30.0
    commit: str = "unknown"

    def __post_init__(self) -> None:
        self.upstream_timeout_s = _validate_finite_positive_float(
            self.upstream_timeout_s, "upstream_timeout_s"
        )
        normalized_tenants: Dict[str, TenantConfig] = {}
        for k, tenant in (self.tenants or {}).items():
            norm_k = k.strip().lower() if isinstance(k, str) else k
            normalized_tenants[norm_k] = tenant
        self.tenants = normalized_tenants

    def authenticate(self, raw_api_key: Optional[str]) -> Optional[TenantConfig]:
        if not isinstance(raw_api_key, str) or not raw_api_key.strip() or not self.tenants:
            return None
        digest = hash_api_key(raw_api_key)
        tenant = self.tenants.get(digest)
        if tenant is not None:
            return tenant
        # Backwards compatibility if a test manually keyed cfg.tenants by raw key
        return self.tenants.get(raw_api_key.strip())

    @classmethod
    def from_env(cls) -> "Settings":
        policy_dir = os.environ.get("LTA_POLICY_DIR", "./policy_packs")
        audit_db_url = os.environ.get("LTA_AUDIT_DB_URL", "sqlite:///./lucid_audit_ledger.db")
        redis_url = os.environ.get("LTA_REDIS_URL", "")
        environment = os.environ.get("LTA_ENV", "production")
        default_provider = os.environ.get("LTA_DEFAULT_PROVIDER", "mock")
        timeout_raw = os.environ.get("LTA_UPSTREAM_TIMEOUT_S", "10.0")
        try:
            upstream_timeout_s = _validate_finite_positive_float(timeout_raw, "upstream_timeout_s")
        except ValueError as exc:
            raise ValueError(f"Invalid LTA_UPSTREAM_TIMEOUT_S: {exc}") from exc

        tenants: Dict[str, TenantConfig] = {}
        tenants_json = os.environ.get("LTA_TENANTS_JSON", "").strip()
        single_key = (os.environ.get("LTA_API_KEY") or os.environ.get("LTA_DEFAULT_API_KEY") or "").strip()

        if tenants_json:
            try:
                parsed = json.loads(tenants_json)
            except json.JSONDecodeError as exc:
                raise ValueError("LTA_TENANTS_JSON must be a valid JSON array") from exc
            if not isinstance(parsed, list):
                raise ValueError("LTA_TENANTS_JSON must be a JSON array of tenant objects")

            for item in parsed:
                if not isinstance(item, dict):
                    raise ValueError("Each entry in LTA_TENANTS_JSON must be a JSON object")
                raw_kh = item.get("key_hash")
                raw_ak = item.get("api_key")
                has_kh = isinstance(raw_kh, str) and bool(raw_kh.strip())
                has_ak = isinstance(raw_ak, str) and bool(raw_ak.strip())
                if not (has_kh or has_ak):
                    raise ValueError(
                        "Each tenant in LTA_TENANTS_JSON must provide a non-empty 'key_hash' or 'api_key'"
                    )
                kh = raw_kh.strip().lower() if has_kh else hash_api_key(raw_ak)
                rpm = _validate_positive_int(item.get("rate_limit_rpm", 60), "rate_limit_rpm")
                tenant = TenantConfig(
                    tenant_id=item.get("tenant_id", ""),
                    key_hash=kh,
                    role=item.get("role", "client"),
                    policy_pack=item.get("policy_pack", "general_enterprise"),
                    provider=item.get("provider", default_provider),
                    upstream_model=item.get("upstream_model", "gpt-4o-mini"),
                    rate_limit_rpm=rpm,
                    metadata=dict(item.get("metadata") or {}),
                )
                tenants[tenant.key_hash] = tenant
        elif single_key:
            rpm_raw = os.environ.get("LTA_RATE_LIMIT_RPM", "60")
            if isinstance(rpm_raw, str):
                try:
                    rpm_val: Any = int(rpm_raw.strip())
                except ValueError as exc:
                    raise ValueError(f"Invalid LTA_RATE_LIMIT_RPM: {exc}") from exc
            else:
                rpm_val = rpm_raw
            try:
                rpm = _validate_positive_int(rpm_val, "rate_limit_rpm")
            except ValueError as exc:
                raise ValueError(f"Invalid LTA_RATE_LIMIT_RPM: {exc}") from exc
            kh = hash_api_key(single_key)
            tenant = TenantConfig(
                tenant_id=os.environ.get("LTA_DEFAULT_TENANT", "default-tenant"),
                key_hash=kh,
                role=os.environ.get("LTA_DEFAULT_ROLE", "admin"),
                policy_pack=os.environ.get("LTA_DEFAULT_POLICY", "general_enterprise"),
                provider=default_provider,
                upstream_model=os.environ.get("LTA_UPSTREAM_MODEL", "gpt-4o-mini"),
                rate_limit_rpm=rpm,
            )
            tenants[kh] = tenant

        api_keys_csv = os.environ.get("API_KEYS", "").strip()
        if not tenants and api_keys_csv:
            rpm = _validate_positive_int(int(os.environ.get("RATE_LIMIT_MAX", os.environ.get("LTA_RATE_LIMIT_RPM", "60"))), "rate_limit_rpm")
            for entry in api_keys_csv.split(","):
                entry = entry.strip()
                if not entry or ":" not in entry:
                    continue
                t_id, _, secret = entry.partition(":")
                t_id, secret = t_id.strip(), secret.strip()
                if t_id and len(secret) >= 24:
                    kh = hash_api_key(secret)
                    tenants[kh] = TenantConfig(
                        tenant_id=t_id,
                        key_hash=kh,
                        role="admin",
                        policy_pack=os.environ.get("LTA_DEFAULT_POLICY", "general_enterprise"),
                        provider=default_provider,
                        upstream_model=os.environ.get("LTA_UPSTREAM_MODEL", "gpt-4o-mini"),
                        rate_limit_rpm=rpm,
                    )

        raw_hmac = (os.environ.get("AUDIT_HMAC_KEY") or os.environ.get("LTA_AUDIT_HMAC_KEY") or "").strip()
        hmac_bytes = raw_hmac.encode("utf-8") if len(raw_hmac) >= 32 else None
        default_hmac_db = "/var/data/lta_hmac_audit.db" if os.path.isdir("/var/data") else "./lta_hmac_audit.db"
        hmac_db_path = (os.environ.get("AUDIT_DB_PATH") or os.environ.get("LTA_HMAC_AUDIT_DB_PATH") or default_hmac_db).strip()
        try:
            proxy_hops = max(0, int(os.environ.get("TRUSTED_PROXY_HOPS", os.environ.get("LTA_TRUSTED_PROXY_HOPS", "0"))))
        except ValueError:
            proxy_hops = 0
        try:
            verify_ttl = max(1.0, float(os.environ.get("AUDIT_VERIFY_TTL_SEC", "30.0")))
        except ValueError:
            verify_ttl = 30.0

        return cls(
            policy_dir=policy_dir,
            audit_db_url=audit_db_url,
            redis_url=redis_url,
            upstream_timeout_s=upstream_timeout_s,
            environment=environment,
            default_provider=default_provider,
            tenants=tenants,
            trusted_proxy_hops=proxy_hops,
            hmac_audit_db_path=hmac_db_path,
            audit_hmac_key=hmac_bytes,
            audit_verify_ttl_sec=verify_ttl,
            commit=os.environ.get("RENDER_GIT_COMMIT", "unknown"),
        )