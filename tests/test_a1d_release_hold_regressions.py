import importlib
import importlib.util
import json as json_mod
import os
import subprocess
import sys
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest
from fastapi.testclient import TestClient

REPO_ROOT = Path(__file__).resolve().parent.parent
TEST_PEPPER = "test-only-pepper-0123456789abcdef0123456789abcdef0123456789abcdef"


@pytest.fixture
def isolated_app_client(monkeypatch: pytest.MonkeyPatch, tmp_path: Path):
    """Build a TestClient with isolated local state and no external network/Redis dependency."""
    audit_db = tmp_path / "audit_test.db"
    monkeypatch.setenv("LTA_API_KEY_PEPPER", TEST_PEPPER)
    monkeypatch.setenv("LTA_API_KEY", "test-client-key-0001")
    monkeypatch.setenv("LTA_DEFAULT_ROLE", "client")
    monkeypatch.setenv("LTA_SHADOW_KEY", "test-shadow-key-0001")
    monkeypatch.setenv("LTA_AUDIT_DB_PATH", str(audit_db))
    monkeypatch.delenv("LTA_REDIS_URL", raising=False)

    import lta.config as cfg_mod
    import lta.app as app_mod

    importlib.reload(cfg_mod)
    importlib.reload(app_mod)

    app = app_mod.create_app() if hasattr(app_mod, "create_app") else app_mod.app
    with TestClient(app) as client:
        yield client, app_mod


def _load_smoke_module(mod_name: str):
    smoke_path = REPO_ROOT / "smoke_test_lta_v240.py"
    if not smoke_path.exists():
        pytest.skip("smoke_test_lta_v240.py not found in repository root")
    spec = importlib.util.spec_from_file_location(mod_name, smoke_path)
    assert spec is not None and spec.loader is not None
    smoke_mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = smoke_mod
    try:
        spec.loader.exec_module(smoke_mod)
    finally:
        sys.modules.pop(mod_name, None)
    return smoke_mod


def test_f13_422_strips_input_and_ctx_without_echoing_sensitive_payload(isolated_app_client):
    client, app_mod = isolated_app_client
    secret_canary = "CANARY_SSN_999-88-7777_PROMPT_SECRET"
    headers = {"Authorization": "Bearer test-shadow-key-0001"}

    # Send JSON-compliant payload with invalid types on string fields to provoke validation errors
    resp = client.post(
        "/v1/shadow/ingest",
        headers=headers,
        json={
            "prompt": ["invalid-list-type", secret_canary],
            "request_id": ["bad-request-id", secret_canary],
            "metadata": {"note": secret_canary},
        },
    )

    assert resp.status_code in (400, 403, 422)
    assert secret_canary not in resp.text

    if resp.status_code == 422:
        body = resp.json()
        detail = body.get("detail", [])
        assert isinstance(detail, list)
        for item in detail:
            if isinstance(item, dict):
                assert "input" not in item
                assert "ctx" not in item

    # If the F-13 422 handler is present on lta.app, verify it strips 'input' and 'ctx'
    handler = getattr(app_mod, "_lta_request_validation_handler", None)
    if callable(handler):
        class _FakeExc:
            def errors(self):
                return [
                    {
                        "type": "string_type",
                        "loc": ("body", "prompt"),
                        "msg": "Input should be a valid string",
                        "input": secret_canary,
                        "ctx": {"given": secret_canary},
                    }
                ]

        import anyio

        async def _invoke():
            return await handler(None, _FakeExc())

        out_resp = anyio.run(_invoke)
        assert out_resp.status_code == 422
        payload = json_mod.loads(out_resp.body.decode("utf-8"))
        assert secret_canary not in json_mod.dumps(payload)
        for err in payload.get("detail", []):
            if isinstance(err, dict):
                assert "input" not in err
                assert "ctx" not in err


def test_f18_shadow_ingest_never_falls_back_to_api_key(monkeypatch: pytest.MonkeyPatch):
    """Verify shadow smoke check fails closed when LTA_SHADOW_KEY is absent, even if LTA_API_KEY is set."""
    smoke_src = (REPO_ROOT / "smoke_test_lta_v240.py").read_text(encoding="utf-8")
    if "LTA_SHADOW_KEY is required" not in smoke_src:
        pytest.skip("A1d F-18 patch not yet applied to smoke_test_lta_v240.py")

    primary_key = "test-primary-api-key-should-never-be-used-for-shadow"
    monkeypatch.setenv("LTA_BASE_URL", "http://127.0.0.1:18080")
    monkeypatch.setenv("LTA_API_KEY", primary_key)
    monkeypatch.delenv("LTA_SHADOW_KEY", raising=False)

    smoke_mod = _load_smoke_module("smoke_test_lta_v240_no_shadow")
    if hasattr(smoke_mod, "SHADOW_KEY"):
        monkeypatch.setattr(smoke_mod, "SHADOW_KEY", "")
    if hasattr(smoke_mod, "API_KEY"):
        monkeypatch.setattr(smoke_mod, "API_KEY", primary_key)

    with patch.object(
        smoke_mod.requests,
        "post",
        side_effect=AssertionError("requests.post must not run without LTA_SHADOW_KEY"),
    ):
        ok, status, msg = smoke_mod.check_shadow_ingest()

    assert ok is False
    assert status is None
    assert "LTA_SHADOW_KEY" in msg
    assert primary_key not in msg


def test_f18_shadow_ingest_uses_only_dedicated_shadow_key(monkeypatch: pytest.MonkeyPatch):
    """Verify shadow smoke check sends only LTA_SHADOW_KEY and never LTA_API_KEY."""
    smoke_src = (REPO_ROOT / "smoke_test_lta_v240.py").read_text(encoding="utf-8")
    if "LTA_SHADOW_KEY is required" not in smoke_src:
        pytest.skip("A1d F-18 patch not yet applied to smoke_test_lta_v240.py")

    primary_key = "test-api-key-do-not-send-on-shadow"
    shadow_key = "test-dedicated-shadow-key-only"

    monkeypatch.setenv("LTA_BASE_URL", "http://127.0.0.1:18080")
    monkeypatch.setenv("LTA_API_KEY", primary_key)
    monkeypatch.setenv("LTA_SHADOW_KEY", shadow_key)

    smoke_mod = _load_smoke_module("smoke_test_lta_v240_shadow_only")
    monkeypatch.setattr(smoke_mod, "API_KEY", primary_key)
    monkeypatch.setattr(smoke_mod, "SHADOW_KEY", shadow_key)

    captured_calls = []

    def _fake_post(url, headers=None, json=None, timeout=None):
        captured_calls.append({"url": url, "headers": headers or {}, "json": json})
        mock_resp = MagicMock()
        mock_resp.status_code = 202
        mock_resp.text = json_mod.dumps({"status": "accepted"}) if isinstance(json, dict) else '{"status":"accepted"}'
        mock_resp.json.return_value = {"status": "accepted", "input_sha256": "a" * 64}
        return mock_resp

    with patch.object(smoke_mod.requests, "post", side_effect=_fake_post):
        ok, status, _ = smoke_mod.check_shadow_ingest()

    assert ok is True
    assert status == 202
    assert len(captured_calls) == 1
    auth_header = captured_calls[0]["headers"].get("Authorization", "")
    assert auth_header == f"Bearer {shadow_key}"
    assert primary_key not in auth_header
    assert primary_key not in json_mod.dumps(captured_calls[0])


def test_c4_ci_without_redis_url_fails_closed_when_guard_present():
    """Once C4 guard is active, CI=true with empty LTA_TEST_REDIS_URL must fail rather than skip."""
    target_test = REPO_ROOT / "tests" / "test_rate_limiter_redis_integration.py"
    if not target_test.exists():
        pytest.skip("tests/test_rate_limiter_redis_integration.py not found")
    if "require_ci_redis_url" not in target_test.read_text(encoding="utf-8"):
        pytest.skip("C4 fail-closed guard not yet applied to test_rate_limiter_redis_integration.py")

    env = {
        k: v
        for k, v in os.environ.items()
        if k not in ("LTA_TEST_REDIS_URL", "LTA_REDIS_URL", "LTA_BASE_URL", "LTA_API_KEY", "LTA_SHADOW_KEY")
    }
    env["CI"] = "true"
    env["LTA_TEST_REDIS_URL"] = ""

    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-o", "addopts=", "-vv", "-rs", str(target_test)],
        cwd=str(REPO_ROOT),
        env=env,
        capture_output=True,
        text=True,
        timeout=60,
    )

    combined_output = f"{proc.stdout}\n{proc.stderr}"
    assert proc.returncode != 0, f"Expected non-zero exit when LTA_TEST_REDIS_URL is blank in CI:\n{combined_output}"
    assert "skipped" not in combined_output.lower() or "0 skipped" in combined_output.lower()
