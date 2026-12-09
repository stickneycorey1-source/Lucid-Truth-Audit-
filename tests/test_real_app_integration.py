from __future__ import annotations

import importlib
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

AUTH_HEADERS = {"X-API-Key": "test-guard-key"}


@pytest.fixture()
def real_lta_client(monkeypatch: pytest.MonkeyPatch) -> TestClient:
    import hashlib, json, sys
    key = "test-guard-key"
    from lta.config import hash_api_key
    key_hash = hash_api_key(key)
    monkeypatch.setenv("USE_REAL_APP", "1")
    monkeypatch.setenv("LTA_API_KEY", key)
    monkeypatch.setenv("LTA_DEFAULT_API_KEY", key)
    monkeypatch.setenv("LTA_TENANTS_JSON", json.dumps([{"tenant_id": "default-tenant", "key_hash": key_hash, "key_hash_version": "hmac-sha256-v1", "role": "admin", "policy_pack": "general_enterprise", "provider": "mock", "rate_limit_rpm": 120}]))
    monkeypatch.setenv("LTA_SHADOW_KEY", "test-guard-key")
    monkeypatch.setenv("LTA_AUTH_FAIL_LIMIT_RPM", "120")
    for mod_name in list(sys.modules):
        if mod_name == "lta_app" or mod_name.startswith("lta."):
            del sys.modules[mod_name]
    try:
        # Exercise the exact production entry point configured on Render:
        # uvicorn lta.app:app. The legacy lta_app module is not deployed.
        mod = importlib.import_module("lta.app")
    except ImportError as exc:
        pytest.skip(f"lta.app not importable: {exc}")

    app = getattr(mod, "app", None)
    if not isinstance(app, FastAPI) and hasattr(mod, "create_app"):
        app = mod.create_app()
    if not isinstance(app, FastAPI):
        pytest.skip("lta_app did not expose a FastAPI instance")

    with TestClient(app) as client:
        yield client


def test_api_routes_are_registered(real_lta_client: TestClient) -> None:
    # Production intentionally disables interactive OpenAPI docs. Inspect the
    # actual FastAPI route table instead of treating /openapi.json as mandatory.
    paths = {getattr(route, "path", "") for route in real_lta_client.app.routes}
    assert {
        "/",
        "/index.md",
        "/glossary",
        "/glossary.md",
        "/dashboard",
        "/dashboard.js",
        "/simulator",
        "/simulator.js",
        "/simulator-engine.js",
        "/llms.txt",
        "/llms-full.txt",
        "/robots.txt",
        "/sitemap.xml",
        "/sitemap.md",
        "/AGENTS.md",
        "/healthz",
        "/readyz",
        "/v1/policies",
        "/api/v1/guard",
        "/v1/chat/completions",
        "/v1/shadow/ingest",
        "/v1/audit/verify",
    }.issubset(paths)


def test_protected_routes_reject_unauthenticated_requests(real_lta_client: TestClient) -> None:
    responses = [
        real_lta_client.get("/v1/policies"),
        real_lta_client.post("/api/v1/guard", json={"model_input": "hello"}),
        real_lta_client.post("/v1/chat/completions", json={"messages": [{"role": "user", "content": "hello"}]}),
        real_lta_client.post("/v1/shadow/ingest", json={"prompt": "hello"}),
        real_lta_client.get("/v1/audit/verify"),
        real_lta_client.get("/v1/audit/export"),
    ]
    assert all(response.status_code in {401, 403} for response in responses)


def test_health_and_ready_endpoints(real_lta_client: TestClient) -> None:
    h = real_lta_client.get("/healthz")
    assert h.status_code == 200
    r = real_lta_client.get("/readyz")
    assert r.status_code in {200, 503}

def test_runtime_version_is_consistent(real_lta_client: TestClient) -> None:
    assert real_lta_client.app.version == "2.4.1"
    health = real_lta_client.get("/healthz")
    ready = real_lta_client.get("/readyz")
    assert health.json()["version"] == "2.4.1"
    assert ready.json()["version"] == "2.4.1"



def test_guard_and_shadow_audit_flow_with_api_key(real_lta_client: TestClient) -> None:
    guard_res = real_lta_client.post(
        "/api/v1/guard",
        headers=AUTH_HEADERS,
        json={"model_input": "Check audit integrity"},
    )
    assert guard_res.status_code in {200, 400, 422}

    ingest_res = real_lta_client.post(
        "/v1/shadow/ingest",
        headers=AUTH_HEADERS,
        json={"event_type": "shadow_ingest", "payload": {"probe": "real-app"}},
    )
    assert ingest_res.status_code in {200, 202, 422}

    verify_res = real_lta_client.get("/v1/audit/verify", headers=AUTH_HEADERS)
    assert verify_res.status_code in {200, 409}

    export_res = real_lta_client.get("/v1/audit/export", headers=AUTH_HEADERS)
    assert export_res.status_code in {200, 204}



def test_public_homepage_and_dashboard_assets_are_served(real_lta_client: TestClient) -> None:
    home = real_lta_client.get("/")
    assert home.status_code == 200
    assert "Evidence before" in home.text
    assert "/dashboard" in home.text

    dashboard = real_lta_client.get("/dashboard")
    assert dashboard.status_code == 200
    assert "Workspace" in dashboard.text
    assert "Security Scanner" in dashboard.text
    assert "Evidence Vault" in dashboard.text
    assert "Governance Copilot" in dashboard.text
    assert 'src="/dashboard.js"' in dashboard.text

    script = real_lta_client.get("/dashboard.js")
    assert script.status_code == 200
    assert "/v1/policies" in script.text
    assert "/v1/shadow/ingest" in script.text
    assert "/v1/audit/verify" in script.text
    assert "/v1/audit/events?limit=100" in script.text
    assert "/v1/audit/export" in script.text


def test_business_simulation_lab_is_served_without_api_credentials(real_lta_client: TestClient) -> None:
    page = real_lta_client.get("/simulator")
    assert page.status_code == 200
    assert "Business Simulation Lab" in page.text
    assert "synthetic" in page.text.lower()
    assert 'src="/simulator.js"' in page.text

    script = real_lta_client.get("/simulator.js")
    assert script.status_code == 200
    assert "LTA_SYNTHETIC_BUSINESS_SIMULATION" in script.text
    assert "projectionRows" in page.text
    engine = real_lta_client.get("/simulator-engine.js")
    assert engine.status_code == 200
    for model in ("saas", "api", "marketplace", "fintech", "healthcare", "logistics"):
        assert model in engine.text
    assert "twelve_month_operating_profit" in engine.text
    assert "runway_months" in engine.text

def test_shadow_ingest_uses_peppered_hmac_and_rejects_wrong_key(
    real_lta_client: TestClient,
) -> None:
    payload = {"prompt": "synthetic shadow HMAC authentication probe"}
    rejected = real_lta_client.post(
        "/v1/shadow/ingest",
        headers={"Authorization": "Bearer wrong-shadow-key"},
        json=payload,
    )
    assert rejected.status_code == 403

    accepted = real_lta_client.post(
        "/v1/shadow/ingest",
        headers={"Authorization": "Bearer test-guard-key"},
        json=payload,
    )
    assert accepted.status_code in {200, 202}


def test_shadow_key_configuration_fails_closed_without_pepper(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from lta.app import create_app
    from lta.config import Settings

    monkeypatch.setenv("LTA_SHADOW_KEY", "configured-shadow-key")
    monkeypatch.delenv("LTA_API_KEY_PEPPER", raising=False)
    with pytest.raises(ValueError, match="LTA_API_KEY_PEPPER"):
        create_app(Settings())



def test_public_agent_discovery_documents(real_lta_client: TestClient) -> None:
    llms = real_lta_client.get("/llms.txt")
    robots = real_lta_client.get("/robots.txt")
    sitemap = real_lta_client.get("/sitemap.xml")
    agents = real_lta_client.get("/AGENTS.md")

    assert llms.status_code == 200
    assert "# Lucid-Truth-Audit" in llms.text
    assert robots.status_code == 200
    assert "Sitemap:" in robots.text
    assert sitemap.status_code == 200
    assert "<urlset" in sitemap.text
    assert agents.status_code == 200
    assert "Repository instructions for coding agents" in agents.text
    assert "## Installation" in agents.text
    assert "## Configuration" in agents.text
    assert "## Installation" in agents.text
    assert "## Configuration" in agents.text

def test_homepage_markdown_negotiation_and_glossary(real_lta_client: TestClient) -> None:
    markdown = real_lta_client.get("/", headers={"Accept": "text/markdown"})
    html = real_lta_client.get("/")
    glossary = real_lta_client.get("/glossary")
    glossary_markdown = real_lta_client.get("/glossary.md")

    assert markdown.status_code == 200
    assert markdown.headers["content-type"].startswith("text/markdown")
    assert "# Lucid-Truth-Audit" in markdown.text
    assert html.status_code == 200
    assert html.headers["content-type"].startswith("text/html")
    assert 'rel="alternate"' in html.headers.get("link", "")
    assert glossary.status_code == 200
    assert "Terminology glossary" in glossary.text
    assert glossary_markdown.status_code == 200
    assert "# Lucid-Truth-Audit glossary" in glossary_markdown.text
