"""Unit tests covering the hardening changes in lta/config.py."""

from __future__ import annotations

import json

import pytest

from lta.config import Settings, TenantConfig, hash_api_key
from lta.credential_hashing import _DOMAIN


@pytest.fixture(autouse=True)
def _clean_lta_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for var in (
        "LTA_TENANTS_JSON",
        "LTA_API_KEY",
        "LTA_DEFAULT_TENANT",
        "LTA_DEFAULT_POLICY",
        "LTA_DEFAULT_PROVIDER",
        "LTA_UPSTREAM_MODEL",
        "LTA_UPSTREAM_TIMEOUT_S",
        "LTA_RATE_LIMIT_RPM",
        "LTA_TEST_API_KEY",
        "LTA_TEST_RATE_LIMIT_RPM",
    ):
        monkeypatch.delenv(var, raising=False)


# ---------------------------------------------------------------------------
# 1. key_hash hidden from repr() & normalized to lowercase
# ---------------------------------------------------------------------------


def test_tenant_config_hides_key_hash_from_repr_and_normalizes_case() -> None:
    raw_hash = hash_api_key("secret-token-123").upper()
    tenant = TenantConfig(tenant_id="acme", key_hash=f"  {raw_hash}  ")

    assert tenant.key_hash == raw_hash.lower()
    assert raw_hash.lower() not in repr(tenant)
    assert raw_hash not in repr(tenant)
    assert "acme" in repr(tenant)


@pytest.mark.parametrize(
    "kwargs,match",
    [
        ({"tenant_id": "", "key_hash": "a" * 64}, "tenant_id"),
        ({"tenant_id": "   ", "key_hash": "a" * 64}, "tenant_id"),
        ({"tenant_id": "acme", "key_hash": "not-a-sha256"}, "key_hash"),
        ({"tenant_id": "acme", "key_hash": "g" * 64}, "key_hash"),
        ({"tenant_id": "acme", "key_hash": "a" * 63}, "key_hash"),
        ({"tenant_id": "acme", "key_hash": "a" * 64, "rate_limit_rpm": 0}, "rate_limit_rpm"),
        ({"tenant_id": "acme", "key_hash": "a" * 64, "rate_limit_rpm": -5}, "rate_limit_rpm"),
    ],
)
def test_tenant_config_rejects_invalid_fields(kwargs: dict, match: str) -> None:
    with pytest.raises(ValueError, match=match):
        TenantConfig(**kwargs)


# ---------------------------------------------------------------------------
# 2. Uppercase key_hash in LTA_TENANTS_JSON authenticates cleanly
# ---------------------------------------------------------------------------


def test_from_env_uppercase_key_hash_authenticates(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    raw_key = "lta-live-key-999"
    entries = [
        {
            "tenant_id": "tenant-1",
            "key_hash": hash_api_key(raw_key).upper(),
            "key_hash_version": "hmac-sha256-v1",
            "policy_pack": "fmcsa",
            "rate_limit_rpm": 120,
            "role": "ADMIN",
        },
        {
            "tenant_id": "tenant-2",
            "api_key": "lta-other-key-888",
        },
    ]
    monkeypatch.setenv("LTA_TENANTS_JSON", json.dumps(entries))

    settings = Settings.from_env()
    matched = settings.authenticate(raw_key)
    assert matched is not None
    assert matched.tenant_id == "tenant-1"
    assert matched.role == "admin"
    assert matched.rate_limit_rpm == 120

    assert settings.authenticate("lta-other-key-888") is not None
    assert settings.authenticate("wrong-key") is None
    assert settings.authenticate("") is None
    assert settings.authenticate(None) is None


# ---------------------------------------------------------------------------
# 3. Malformed LTA_TENANTS_JSON root types and empty credentials rejected
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "payload,match",
    [
        (json.dumps({"tenant_id": "not-a-list"}), "JSON array"),
        (json.dumps(["not-a-dict"]), "JSON object"),
        (json.dumps([{"tenant_id": "t1", "api_key": "   "}]), "non-empty 'key_hash' or 'api_key'"),
        (json.dumps([{"tenant_id": "t1"}]), "non-empty 'key_hash' or 'api_key'"),
        (
            json.dumps([{"tenant_id": "t1", "api_key": "k1", "rate_limit_rpm": True}]),
            "rate_limit_rpm",
        ),
        (
            json.dumps([{"tenant_id": "t1", "api_key": "k1", "rate_limit_rpm": 0}]),
            "rate_limit_rpm",
        ),
    ],
)
def test_from_env_rejects_malformed_tenants_json(
    monkeypatch: pytest.MonkeyPatch, payload: str, match: str
) -> None:
    monkeypatch.setenv("LTA_TENANTS_JSON", payload)
    with pytest.raises(ValueError, match=match):
        Settings.from_env()


# ---------------------------------------------------------------------------
# 4. upstream_timeout_s & LTA_RATE_LIMIT_RPM validation
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_timeout", ["0", "-10", "nan", "inf", "-inf", "abc"])
def test_from_env_rejects_invalid_upstream_timeout(
    monkeypatch: pytest.MonkeyPatch, bad_timeout: str
) -> None:
    monkeypatch.setenv("LTA_UPSTREAM_TIMEOUT_S", bad_timeout)
    with pytest.raises(ValueError, match="LTA_UPSTREAM_TIMEOUT_S"):
        Settings.from_env()


@pytest.mark.parametrize("bad_timeout", [0.0, -1.0, float("nan"), float("inf")])
def test_settings_direct_init_rejects_invalid_timeout(bad_timeout: float) -> None:
    with pytest.raises(ValueError, match="upstream_timeout_s"):
        Settings(upstream_timeout_s=bad_timeout)


@pytest.mark.parametrize("bad_rpm", ["0", "-5", "abc"])
def test_single_key_mode_rejects_invalid_rate_limit_rpm(
    monkeypatch: pytest.MonkeyPatch, bad_rpm: str
) -> None:
    monkeypatch.setenv("LTA_API_KEY", "single-admin-key")
    monkeypatch.setenv("LTA_RATE_LIMIT_RPM", bad_rpm)
    with pytest.raises(ValueError, match="LTA_RATE_LIMIT_RPM"):
        Settings.from_env()


# ---------------------------------------------------------------------------
# 5. Fail-closed when unconfigured
# ---------------------------------------------------------------------------


def test_from_env_unconfigured_fails_closed() -> None:
    settings = Settings.from_env()
    assert settings.tenants == {}
    assert settings.authenticate("any-key") is None


def test_api_key_hmac_is_pepper_bound_and_stable() -> None:
    from lta.credential_hashing import hash_api_key as hmac_hash

    pepper = b"p" * 32
    digest = hmac_hash("same-api-key", pepper)
    assert digest == hmac_hash("same-api-key", pepper)
    assert digest != hmac_hash("same-api-key", b"q" * 32)
    assert digest != hmac_hash("different-api-key", pepper)


def test_api_key_hmac_domain_separator_has_nul_terminator() -> None:
    assert _DOMAIN == b"lucid-truth-audit:api-key:v1\x00"


def test_from_env_requires_dedicated_pepper_for_configured_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LTA_API_KEY", "a-production-style-test-key-that-is-long-enough")
    monkeypatch.delenv("LTA_API_KEY_PEPPER", raising=False)
    with pytest.raises(ValueError, match="LTA_API_KEY_PEPPER"):
        Settings.from_env()


def test_from_env_rejects_unversioned_legacy_key_hash(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LTA_TENANTS_JSON", json.dumps([{"tenant_id": "legacy", "key_hash": "a" * 64}]))
    with pytest.raises(ValueError, match="key_hash_version"):
        Settings.from_env()


def test_from_env_rejects_invalid_pepper_length(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LTA_API_KEY", "a-production-style-test-key-that-is-long-enough")
    monkeypatch.setenv("LTA_API_KEY_PEPPER", "too-short")
    with pytest.raises(ValueError, match="32 UTF-8 bytes"):
        Settings.from_env()


def test_test_api_key_adds_separate_low_privilege_tenant(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("LTA_API_KEY_PEPPER", "p" * 48)
    monkeypatch.setenv("LTA_API_KEY", "existing-production-admin-key-long-enough")
    monkeypatch.setenv("LTA_TEST_API_KEY", "separate-rate-limit-test-key-" + "x" * 32)
    monkeypatch.delenv("LTA_TENANTS_JSON", raising=False)
    monkeypatch.delenv("API_KEYS", raising=False)

    settings = Settings.from_env()
    admin = settings.authenticate("existing-production-admin-key-long-enough")
    test_tenant = settings.authenticate("separate-rate-limit-test-key-" + "x" * 32)

    assert admin is not None and admin.role == "admin"
    assert test_tenant is not None
    assert test_tenant.tenant_id == "lta-rate-limit-test"
    assert test_tenant.role == "client"
    assert test_tenant.provider == "mock"
    assert test_tenant.rate_limit_rpm == 5



def test_from_env_rejects_duplicate_tenant_credentials(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shared_key = "same-credential-shared-by-two-tenants"
    entries = [
        {"tenant_id": "tenant-a", "api_key": shared_key},
        {"tenant_id": "tenant-b", "api_key": shared_key},
    ]
    monkeypatch.setenv("LTA_TENANTS_JSON", json.dumps(entries))
    with pytest.raises(ValueError, match="Duplicate tenant credential"):
        Settings.from_env()


def test_from_env_rejects_duplicate_api_keys_entries(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    shared_key = "same-credential-shared-by-two-tenants"
    monkeypatch.setenv("API_KEYS", f"tenant-a:{shared_key},tenant-b:{shared_key}")
    with pytest.raises(ValueError, match="Duplicate API credential"):
        Settings.from_env()
