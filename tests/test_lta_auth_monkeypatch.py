from __future__ import annotations

import importlib
import json
import sys
from typing import Any

from fastapi import FastAPI
from fastapi.testclient import TestClient
import pytest


def _load_gateway_app(monkeypatch: pytest.MonkeyPatch) -> FastAPI:
    """Import or build the FastAPI app from lta_app after env vars are monkeypatched."""
    sys.modules.pop("lta_app", None)
    mod = importlib.import_module("lta_app")
    if hasattr(mod, "create_app") and callable(mod.create_app):
        app = mod.create_app()
    elif hasattr(mod, "app"):
        app = mod.app
    elif hasattr(mod, "fastapi_app"):
        app = mod.fastapi_app
    else:
        raise RuntimeError("lta_app does not expose create_app(), app, or fastapi_app")
    assert isinstance(app, FastAPI)
    return app


def _build_client(
    monkeypatch: pytest.MonkeyPatch,
    *,
    api_key: str = "test-tenant-key-001",
    shadow_key: str = "test-shadow-key-999",
    extra_env: dict[str, str] | None = None,
) -> TestClient:
    """Configure environment variables via monkeypatch and return a FastAPI TestClient."""
    monkeypatch.setenv("LTA_DEFAULT_PROVIDER", "mock")
    monkeypatch.setenv("LTA_AUDIT_DB_URL", "sqlite:///:memory:")
    monkeypatch.setenv("LTA_DEFAULT_API_KEY", api_key)
    monkeypatch.setenv("LTA_SHADOW_KEY", shadow_key)
    monkeypatch.setenv(
        "LTA_TENANTS_JSON",
        json.dumps(
            [
                {
                    "tenant_id": "tenant-alpha",
                    "api_key": api_key,
                    "role": "admin",
                    "policy_pack": "default",
                    "provider": "mock",
                    "rate_limit_rpm": 120,
                }
            ]
        ),
    )
    if extra_env:
        for k, v in extra_env.items():
            monkeypatch.setenv(k, v)

    app = _load_gateway_app(monkeypatch)
    return TestClient(app, raise_server_exceptions=False)


def _pick_protected_route(client: TestClient) -> tuple[str, str, dict[str, Any] | None]:
    """Find a non-health, non-shadow route from OpenAPI or fall back to /v1/audit/verify."""
    schema = client.get("/openapi.json")
    if schema.status_code == 200:
        paths: dict[str, Any] = schema.json().get("paths", {})
        for path, methods in paths.items():
            if path in {"/healthz", "/readyz", "/metrics"} or path.startswith("/v1/shadow"):
                continue
            if "get" in methods:
                return "GET", path, None
            if "post" in methods:
                return "POST", path, {"prompt": "benign local auth check"}
    return "GET", "/v1/audit/verify", None


def test_tenant_api_key_auth_x_api_key_and_bearer(monkeypatch: pytest.MonkeyPatch) -> None:
    """Valid tenant API keys succeed via X-API-Key or Authorization Bearer; invalid/missing keys are rejected."""
    client = _build_client(
        monkeypatch,
        api_key="tenant-secret-key-123",
        shadow_key="shadow-secret-key-456",
    )
    method, path, payload = _pick_protected_route(client)

    missing_resp = client.request(method, path, json=payload)
    assert missing_resp.status_code in (401, 403)

    bad_resp = client.request(method, path, headers={"X-API-Key": "wrong-key"}, json=payload)
    assert bad_resp.status_code in (401, 403)

    x_key_resp = client.request(method, path, headers={"X-API-Key": "tenant-secret-key-123"}, json=payload)
    assert x_key_resp.status_code not in (401, 403), x_key_resp.text

    bearer_resp = client.request(
        method,
        path,
        headers={"Authorization": "Bearer tenant-secret-key-123"},
        json=payload,
    )
    assert bearer_resp.status_code not in (401, 403), bearer_resp.text


def test_shadow_ingest_auth_enforces_lta_shadow_key(monkeypatch: pytest.MonkeyPatch) -> None:
    """Shadow ingest rejects missing/wrong bearer tokens and accepts LTA_SHADOW_KEY without live network calls."""
    client = _build_client(
        monkeypatch,
        api_key="tenant-secret-key-123",
        shadow_key="shadow-secret-key-456",
    )
    shadow_payload = {"prompt": "local shadow auth verification"}

    no_auth = client.post("/v1/shadow/ingest", json=shadow_payload)
    assert no_auth.status_code in (401, 403)

    bad_bearer = client.post(
        "/v1/shadow/ingest",
        headers={"Authorization": "Bearer wrong-shadow-token"},
        json=shadow_payload,
    )
    assert bad_bearer.status_code in (401, 403)
    body = bad_bearer.json()
    detail = body.get("detail", body)
    if isinstance(detail, dict):
        assert detail.get("vector") == "auth.invalid_credentials"

    valid_shadow = client.post(
        "/v1/shadow/ingest",
        headers={"Authorization": "Bearer shadow-secret-key-456"},
        json=shadow_payload,
    )
    assert valid_shadow.status_code in (200, 202), valid_shadow.text
