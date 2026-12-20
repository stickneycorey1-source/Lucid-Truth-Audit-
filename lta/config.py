from __future__ import annotations

from dataclasses import dataclass, field
import hmac
import json
import logging
import math
import os
import re
from typing import Any, Dict, Optional

from lta.credential_hashing import HASH_VERSION, hash_api_key, load_api_key_pepper

logger = logging.getLogger("lta.config")

_HEX64_RE = re.compile(r"^[0-9a-f]{64}$")
_MIN_RECOMMENDED_KEY_LEN = 24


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


@dataclass
class TenantConfig:
    tenant_id: str = "default-tenant"
    key_hash: str = field(default="", repr=False)
    api_key: Optional[str] = field(default=None, repr=False)
    key_hash_version: str = field(default=HASH_VERSION, repr=False)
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

        if self.key_hash_version != HASH_VERSION:
            raise ValueError(f"key_hash_version must be {HASH_VERSION}")
        if not isinstance(self.key_hash, str):
            raise ValueError("key_hash must be a 64-character lowercase hex HMAC-SHA-256 digest")
        normalized_hash = self.key_hash.strip().lower()
        if not _HEX64_RE.match(normalized_hash):
            raise ValueError("key_hash must be a 64-character hex HMAC-SHA-256 digest")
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
    hmac_audit_db_path: str = ""
    audit_hmac_key: Optional[bytes] = field(default=None, repr=False)
    audit_hmac_verification_keys: tuple[bytes, ...] = field(default_factory=tuple, repr=False)
    audit_verify_ttl_sec: float = 30.0
    api_key_pepper: Optional[bytes] = field(default=None, repr=False)
    commit: str = "unknown"
    audit_db_auth_token: Optional[str] = field(default=None, repr=False)
    hmac_audit_db_auth_token: Optional[str] = field(default=None, repr=False)

    def __post_init__(self) -> None:
        self.upstream_timeout_s = _validate_finite_positive_float(
            self.upstream_timeout_s, "upstream_timeout_s"
        )
        remote_ledger = self.audit_db_url.strip().lower().startswith(("libsql://", "turso://"))
        if remote_ledger and not (self.audit_db_auth_token or "").strip():
            raise ValueError("LTA_AUDIT_DB_AUTH_TOKEN is required for remote Turso ledger storage")
        if self.hmac_audit_db_path.strip().lower().startswith(("libsql://", "turso://")):
            if not (self.hmac_audit_db_auth_token or "").strip():
                raise ValueError("LTA_HMAC_AUDIT_DB_AUTH_TOKEN is required for remote Turso HMAC storage")
            if self.audit_hmac_key is None:
                raise ValueError("AUDIT_HMAC_KEY is required when remote Turso HMAC storage is configured")
        normalized_hmac_keys = []
        for candidate in self.audit_hmac_verification_keys:
            if not isinstance(candidate, bytes) or len(candidate) < 32:
                raise ValueError("every AUDIT_HMAC_PREVIOUS_KEYS entry must contain at least 32 UTF-8 bytes")
            if candidate != self.audit_hmac_key and candidate not in normalized_hmac_keys:
                normalized_hmac_keys.append(candidate)
        if len(normalized_hmac_keys) > 10:
            raise ValueError("AUDIT_HMAC_PREVIOUS_KEYS may contain at most 10 prior keys")
        self.audit_hmac_verification_keys = tuple(normalized_hmac_keys)
        if self.api_key_pepper is None:
            try:
                self.api_key_pepper = load_api_key_pepper()
            except ValueError:
                self.api_key_pepper = None
        else:
            self.api_key_pepper = load_api_key_pepper(self.api_key_pepper)
        if (self.tenants or os.environ.get("LTA_SHADOW_KEY", "").strip()) and self.api_key_pepper is None:
            raise ValueError("LTA_API_KEY_PEPPER is required when tenant authentication is configured")
        normalized_tenants: Dict[str, TenantConfig] = {}
        for k, tenant in (self.tenants or {}).items():
            if isinstance(k, str):
                k_norm = k.strip().lower()
                norm_k = k_norm if _HEX64_RE.match(k_norm) else hash_api_key(k, self.api_key_pepper)
            else:
                norm_k = k
            normalized_tenants[norm_k] = tenant
        self.tenants = normalized_tenants

    def authenticate(self, raw_api_key: Optional[str]) -> Optional[TenantConfig]:
        if not isinstance(raw_api_key, str) or not raw_api_key.strip() or not self.tenants or self.api_key_pepper is None:
            return None
        presented = hash_api_key(raw_api_key, self.api_key_pepper)
        matched = None
        for stored_digest, tenant in self.tenants.items():
            if hmac.compare_digest(presented, stored_digest):
                matched = tenant
        return matched

    @classmethod
    def from_env(cls) -> "Settings":
        policy_dir = os.environ.get("LTA_POLICY_DIR", "./policy_packs")
        audit_db_url = (
            os.environ.get("TURSO_DATABASE_URL")
            or os.environ.get("LTA_AUDIT_DB_URL")
            or "sqlite:///./lucid_audit_ledger.db"
        ).strip()
        audit_db_auth_token = (
            os.environ.get("TURSO_AUTH_TOKEN")
            or os.environ.get("LTA_AUDIT_DB_AUTH_TOKEN")
            or ""
        ).strip() or None
        redis_url = os.environ.get("LTA_REDIS_URL", "")
        environment = os.environ.get("LTA_ENV", "production")
        default_provider = os.environ.get("LTA_DEFAULT_PROVIDER", "mock")
        timeout_raw = os.environ.get("LTA_UPSTREAM_TIMEOUT_S", "10.0")
        try:
            upstream_timeout_s = _validate_finite_positive_float(timeout_raw, "upstream_timeout_s")
        except ValueError as exc:
            raise ValueError(f"Invalid LTA_UPSTREAM_TIMEOUT_S: {exc}") from exc

        tenants: Dict[str, TenantConfig] = {}
        tenant_source = "none"
        tenants_json = os.environ.get("LTA_TENANTS_JSON", "").strip()
        single_key = (os.environ.get("LTA_API_KEY") or os.environ.get("LTA_DEFAULT_API_KEY") or "").strip()
        api_keys_csv = os.environ.get("API_KEYS", "").strip()
        shadow_key = os.environ.get("LTA_SHADOW_KEY", "").strip()
        test_key = os.environ.get("LTA_TEST_API_KEY", "").strip()
        api_key_pepper = load_api_key_pepper() if (tenants_json or single_key or api_keys_csv or shadow_key or test_key) else None

        if tenants_json:
            tenant_source = "LTA_TENANTS_JSON"
            if single_key:
                logger.warning(
                    "LTA_API_KEY / LTA_DEFAULT_API_KEY is set but IGNORED because "
                    "LTA_TENANTS_JSON is set. Remove one of them."
                )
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
                if has_kh and item.get("key_hash_version") != HASH_VERSION:
                    raise ValueError(f"Precomputed tenant key_hash requires key_hash_version={HASH_VERSION}")
                kh = raw_kh.strip().lower() if has_kh else hash_api_key(raw_ak, api_key_pepper)
                rpm = _validate_positive_int(item.get("rate_limit_rpm", 60), "rate_limit_rpm")
                tenant = TenantConfig(
                    tenant_id=item.get("tenant_id", ""),
                    key_hash=kh,
                    key_hash_version=HASH_VERSION,
                    role=item.get("role", "client"),
                    policy_pack=item.get("policy_pack", "general_enterprise"),
                    provider=item.get("provider", default_provider),
                    upstream_model=item.get("upstream_model", "gpt-4o-mini"),
                    rate_limit_rpm=rpm,
                    metadata=dict(item.get("metadata") or {}),
                )
                if tenant.key_hash in tenants:
                    raise ValueError(
                        "Duplicate tenant credential detected in LTA_TENANTS_JSON; "
                        "each tenant must have a unique API credential"
                    )
                tenants[tenant.key_hash] = tenant
        elif single_key:
            tenant_source = "LTA_API_KEY" if os.environ.get("LTA_API_KEY") else "LTA_DEFAULT_API_KEY"
            if os.environ.get("LTA_API_KEY") and os.environ.get("LTA_DEFAULT_API_KEY"):
                logger.warning("Both LTA_API_KEY and LTA_DEFAULT_API_KEY are set; LTA_DEFAULT_API_KEY is ignored.")
            if len(single_key) < _MIN_RECOMMENDED_KEY_LEN:
                logger.warning(
                    "%s is shorter than %d characters. Use a random key, e.g. "
                    "python -c \"import secrets; print(secrets.token_urlsafe(32))\"",
                    tenant_source,
                    _MIN_RECOMMENDED_KEY_LEN,
                )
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
            kh = hash_api_key(single_key, api_key_pepper)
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

        if not tenants and api_keys_csv:
            tenant_source = "API_KEYS"
            rpm = _validate_positive_int(int(os.environ.get("RATE_LIMIT_MAX", os.environ.get("LTA_RATE_LIMIT_RPM", "60"))), "rate_limit_rpm")
            for position, entry in enumerate(api_keys_csv.split(","), start=1):
                entry = entry.strip()
                if not entry:
                    continue
                if ":" not in entry:
                    logger.warning("API_KEYS entry %d skipped: expected 'tenant_id:secret'.", position)
                    continue
                t_id, _, secret = entry.partition(":")
                t_id, secret = t_id.strip(), secret.strip()
                if t_id and len(secret) >= 24:
                    kh = hash_api_key(secret, api_key_pepper)
                    if kh in tenants:
                        raise ValueError(
                            "Duplicate API credential detected in API_KEYS; "
                            "each tenant must have a unique API credential"
                        )
                    tenants[kh] = TenantConfig(
                        tenant_id=t_id,
                        key_hash=kh,
                        role="admin",
                        policy_pack=os.environ.get("LTA_DEFAULT_POLICY", "general_enterprise"),
                        provider=default_provider,
                        upstream_model=os.environ.get("LTA_UPSTREAM_MODEL", "gpt-4o-mini"),
                        rate_limit_rpm=rpm,
                    )
                else:
                    logger.warning("API_KEYS entry %d skipped: empty tenant_id or secret under 24 characters.", position)

        # A dedicated, least-privilege test tenant is additive: it never replaces
        # LTA_API_KEY or entries loaded from LTA_TENANTS_JSON / API_KEYS.
        if test_key:
            if len(test_key) < 32:
                raise ValueError("LTA_TEST_API_KEY must contain at least 32 characters")
            test_rpm_raw = os.environ.get("LTA_TEST_RATE_LIMIT_RPM", "5")
            try:
                test_rpm = _validate_positive_int(int(test_rpm_raw), "LTA_TEST_RATE_LIMIT_RPM")
            except (TypeError, ValueError) as exc:
                raise ValueError(f"Invalid LTA_TEST_RATE_LIMIT_RPM: {exc}") from exc
            test_hash = hash_api_key(test_key, api_key_pepper)
            if test_hash in tenants:
                raise ValueError("LTA_TEST_API_KEY must be distinct from every configured tenant key")
            tenants[test_hash] = TenantConfig(
                tenant_id="lta-rate-limit-test",
                key_hash=test_hash,
                role="client",
                policy_pack="general_enterprise",
                provider="mock",
                rate_limit_rpm=test_rpm,
            )

        if not tenants:
            logger.error(
                "No tenants loaded. Set LTA_API_KEY, LTA_TENANTS_JSON or API_KEYS. "
                "Every authenticated request will fail with 500 auth.unconfigured."
            )
        else:
            for t in tenants.values():
                logger.info(
                    "Tenant loaded: id=%s role=%s source=%s",
                    t.tenant_id, t.role, tenant_source,
                )

        raw_hmac = (os.environ.get("AUDIT_HMAC_KEY") or os.environ.get("LTA_AUDIT_HMAC_KEY") or "").strip()
        hmac_bytes = raw_hmac.encode("utf-8") if len(raw_hmac.encode("utf-8")) >= 32 else None
        previous_hmac_keys_raw = os.environ.get("AUDIT_HMAC_PREVIOUS_KEYS", "").strip()
        previous_hmac_keys = []
        if previous_hmac_keys_raw:
            try:
                previous_values = json.loads(previous_hmac_keys_raw)
            except json.JSONDecodeError:
                # Accept one raw historical key for compatibility with secrets
                # stored before the keyring setting was introduced. Multiple
                # keys must be supplied as an explicit JSON array.
                previous_values = [previous_hmac_keys_raw]
            if isinstance(previous_values, str):
                previous_values = [previous_values]
            if not isinstance(previous_values, list) or any(not isinstance(item, str) or not item.strip() for item in previous_values):
                raise ValueError("AUDIT_HMAC_PREVIOUS_KEYS must be a JSON array or one raw prior key")
            if len(previous_values) > 10:
                raise ValueError("AUDIT_HMAC_PREVIOUS_KEYS may contain at most 10 prior keys")
            previous_hmac_keys = [item.strip().encode("utf-8") for item in previous_values]
            if any(len(item) < 32 for item in previous_hmac_keys):
                raise ValueError("every AUDIT_HMAC_PREVIOUS_KEYS entry must contain at least 32 UTF-8 bytes")
        if raw_hmac and hmac_bytes is None:
            logger.warning("HMAC audit log DISABLED: AUDIT_HMAC_KEY / LTA_AUDIT_HMAC_KEY is shorter than 32 characters.")
        default_hmac_db = "/var/data/lta_hmac_audit.db" if os.path.isdir("/var/data") else "./lta_hmac_audit.db"
        hmac_db_path = (
            os.environ.get("TURSO_HMAC_DATABASE_URL")
            or os.environ.get("LTA_HMAC_AUDIT_DB_URL")
            or os.environ.get("AUDIT_DB_PATH")
            or os.environ.get("LTA_HMAC_AUDIT_DB_PATH")
            or default_hmac_db
        ).strip()
        hmac_db_auth_token = (
            os.environ.get("TURSO_HMAC_AUTH_TOKEN")
            or os.environ.get("LTA_HMAC_AUDIT_DB_AUTH_TOKEN")
            or ""
        ).strip() or None
        if os.environ.get("AUDIT_DB_PATH") and not (
            os.environ.get("TURSO_HMAC_DATABASE_URL")
            or os.environ.get("LTA_HMAC_AUDIT_DB_URL")
        ):
            logger.warning(
                "AUDIT_DB_PATH is set and is used as the HMAC audit DB path (%s). "
                "This was the SQLite ledger path in older versions; remove it if it is stale.",
                hmac_db_path,
            )
        try:
            verify_ttl = max(1.0, float(os.environ.get("AUDIT_VERIFY_TTL_SEC", "30.0")))
        except ValueError:
            verify_ttl = 30.0

        return cls(
            policy_dir=policy_dir,
            audit_db_url=audit_db_url,
            audit_db_auth_token=audit_db_auth_token,
            redis_url=redis_url,
            upstream_timeout_s=upstream_timeout_s,
            environment=environment,
            default_provider=default_provider,
            tenants=tenants,
            hmac_audit_db_path=hmac_db_path,
            hmac_audit_db_auth_token=hmac_db_auth_token,
            audit_hmac_key=hmac_bytes,
            audit_hmac_verification_keys=tuple(previous_hmac_keys),
            audit_verify_ttl_sec=verify_ttl,
            api_key_pepper=api_key_pepper,
            commit=os.environ.get("RENDER_GIT_COMMIT", "unknown"),
        )
