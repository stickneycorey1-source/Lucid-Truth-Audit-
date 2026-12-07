"""P0 regression tests: shadow fail-closed semantics, strict SHA-256 hash validation, and degraded audit state."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import lta.app as lta_app_mod
from lta.config import Settings, TenantConfig
from lta.credential_hashing import hash_api_key


_P0_TEST_PEPPER = b"p0-evidence-integrity-test-pepper-2026-12"


def _make_app(tmp_path: Path, name: str):
    key = "p0-test-key-at-least-24-chars-long"
    # Pin the same explicit pepper for digest creation and Settings so this
    # auth fixture cannot drift with process or CI environment variables.
    kh = hash_api_key(key, _P0_TEST_PEPPER)
    cfg = Settings(
        audit_db_url=f"sqlite:///{tmp_path / name}",
        redis_url=None,
        default_provider="mock",
        api_key_pepper=_P0_TEST_PEPPER,
        tenants={kh: TenantConfig(tenant_id="p0_tenant", key_hash=kh, role="admin")},
    )
    assert cfg.authenticate(key) is not None
    return lta_app_mod.create_app(cfg), {"X-API-Key": key}


@pytest.mark.parametrize(
    "bad_hash",
    ["", "abc123", "0" * 63, "0" * 65, "z" * 64, "not-a-sha256-digest"],
)
def test_extract_entry_hash_rejects_malformed_and_truncated_digests(bad_hash: str) -> None:
    assert lta_app_mod._extract_entry_hash({"entry_hash": bad_hash}) == ""
    assert lta_app_mod._extract_entry_hash(None, fallback_seed="do-not-fabricate") == ""


def test_extract_entry_hash_accepts_valid_64_hex_lowercase() -> None:
    valid = "A" * 64
    assert lta_app_mod._extract_entry_hash({"entry_hash": valid}) == "a" * 64


def test_shadow_evaluation_failure_never_reports_allow(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("LTA_SHADOW_KEY", raising=False)
    app, headers = _make_app(tmp_path, "shadow_eval_err.db")

    def _boom(*args, **kwargs):
        raise RuntimeError("policy engine crashed")

    monkeypatch.setattr(app.state.lta_runtime.policy_engine, "evaluate_input", _boom)

    with TestClient(app) as client:
        r = client.post("/v1/shadow/ingest", json={"prompt": "test prompt"}, headers=headers)
        assert r.status_code == 202
        body = r.json()
        assert body["evaluation_status"] == "evaluation_error"
        assert body["would_allow"] is None
        assert body["vector"] == "shadow.evaluation_error"
        assert body["degraded"] is True
        assert body["audit_persisted"] is True
        assert body["audit_status"] == "persisted"

        exported = client.get("/v1/audit/export", headers=headers).text
        assert "SHADOW_EVAL_ERROR" in exported
        assert "SHADOW_ALLOW" not in exported


def test_shadow_failed_or_corrupt_audit_write_marks_unpersisted(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    monkeypatch.delenv("LTA_SHADOW_KEY", raising=False)
    app, headers = _make_app(tmp_path, "shadow_db_err.db")

    monkeypatch.setattr(
        app.state.audit_ledger,
        "record",
        lambda *a, **kw: {"seq_id": 1, "entry_hash": "short_bad_hash"},
    )

    with TestClient(app) as client:
        r = client.post("/v1/shadow/ingest", json={"prompt": "test prompt"}, headers=headers)
        assert r.status_code == 202
        body = r.json()
        assert body["audit_persisted"] is False
        assert body["audit_status"] == "degraded_unpersisted"
        assert body["degraded"] is True
        assert body["entry_hash"] == ""
        assert body["seq_id"] is None
"