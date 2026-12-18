from __future__ import annotations

import importlib
import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

AUTH_HEADERS = {"X-API-Key": "test-guard-key"}


@pytest.fixture()
def real_lta_client(monkeypatch: pytest.MonkeyPatch, tmp_path) -> TestClient:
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
    # Keep this application-level fixture isolated even when CI provides
    # dedicated Turso credentials for the opt-in integration suite.
    for variable in (
        "TURSO_DATABASE_URL",
        "TURSO_AUTH_TOKEN",
        "TURSO_HMAC_DATABASE_URL",
        "LTA_HMAC_AUDIT_DB_URL",
        "AUDIT_DB_PATH",
        "TURSO_HMAC_AUTH_TOKEN",
        "LTA_HMAC_AUDIT_DB_AUTH_TOKEN",
    ):
        monkeypatch.delenv(variable, raising=False)
    monkeypatch.setenv("LTA_AUDIT_DB_URL", f"sqlite:///{tmp_path / 'primary-audit.db'}")
    monkeypatch.setenv("AUDIT_HMAC_KEY", "integration-test-hmac-key-material-0001")
    monkeypatch.setenv("LTA_HMAC_AUDIT_DB_PATH", str(tmp_path / "hmac-audit.db"))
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
        "/v1/evidence",
        "/v1/evidence/verify",
        "/v1/evidence/export",
        "/v1/evidence/hmac/reconcile",
    }.issubset(paths)


def test_protected_routes_reject_unauthenticated_requests(real_lta_client: TestClient) -> None:
    responses = [
        real_lta_client.get("/v1/policies"),
        real_lta_client.post("/api/v1/guard", json={"model_input": "hello"}),
        real_lta_client.post("/v1/chat/completions", json={"messages": [{"role": "user", "content": "hello"}]}),
        real_lta_client.post("/v1/shadow/ingest", json={"prompt": "hello"}),
        real_lta_client.get("/v1/audit/verify"),
        real_lta_client.get("/v1/audit/export"),
        real_lta_client.get("/v1/evidence"),
        real_lta_client.get("/v1/evidence/verify"),
        real_lta_client.get("/v1/evidence/export"),
        real_lta_client.post("/v1/evidence", json={}),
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
    assert "# Truvell" in llms.text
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
    assert "# Truvell" in markdown.text
    assert html.status_code == 200
    assert html.headers["content-type"].startswith("text/html")
    assert 'rel="alternate"' in html.headers.get("link", "")
    assert glossary.status_code == 200
    assert "Terminology glossary" in glossary.text
    assert glossary_markdown.status_code == 200
    assert "# Truvell glossary" in glossary_markdown.text



def test_signed_evidence_ingestion_binds_persists_and_rejects_replay(
    real_lta_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import base64
    import hashlib
    import json
    import uuid
    from datetime import datetime, timedelta, timezone

    import rfc8785
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    from app.signed_receipts import DOMAIN

    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    encode = lambda value: base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
    submission = {
        "evidence_id": "integration-signed-evidence-001",
        "claim": "The evaluated claim is supported by the submitted source.",
        "source_uri": "https://example.invalid/evidence/001",
        "source_sha256": hashlib.sha256(b"source-bytes").hexdigest(),
        "evidence_summary": "Synthetic integration evidence.",
        "evidence_type": "document",
        "rule_id": "test-rule",
        "rule_version": "1.0.0",
        "rule_definition": {"rule_id": "test-rule", "rule_version": "1.0.0", "threshold": 0.8},
        "evaluator_id": "integration-evaluator",
        "evaluator_version": "1.0.0",
        "evaluator_artifact_sha256": hashlib.sha256(b"evaluator-artifact").hexdigest(),
        "evaluation_input": {
            "claim": "The evaluated claim is supported by the submitted source.",
            "source_uri": "https://example.invalid/evidence/001",
            "evidence_summary": "Synthetic integration evidence.",
            "evidence_type": "document",
        },
        "evaluation_output": {"decision": "review", "score": 0.91},
        "scoring_configuration": {"threshold": 0.8},
    }
    digest = lambda value: hashlib.sha256(rfc8785.dumps(value)).hexdigest()
    issued_at_time = datetime.now(timezone.utc)
    issued_at = issued_at_time.isoformat(timespec="microseconds").replace("+00:00", "Z")
    receipt_body = {
        "schema_version": 1,
        "algorithm": "Ed25519",
        "issuer": "integration-test-issuer",
        "key_id": "integration-test-key",
        "evaluator_id": submission["evaluator_id"],
        "evaluator_artifact_sha256": submission["evaluator_artifact_sha256"],
        "evaluation_input_sha256": digest(submission["evaluation_input"]),
        "evaluation_output_sha256": digest(submission["evaluation_output"]),
        "scoring_configuration_sha256": digest(submission["scoring_configuration"]),
        "tenant_id": "default-tenant",
        "evidence_id": submission["evidence_id"],
        "source_sha256": submission["source_sha256"],
        "rule_definition_sha256": digest(submission["rule_definition"]),
        "run_id": "integration-run-001",
        "issued_at": issued_at,
        "nonce": str(uuid.uuid4()),
        "workload_identity": {"subject": "integration-test"},
    }
    receipt = {
        "body": receipt_body,
        "signature": encode(private_key.sign(DOMAIN + rfc8785.dumps(receipt_body))),
    }
    trust_bundle = {
        "schema_version": 1,
        "bundle_id": "integration-test-trust-bundle",
        "keys": [{
            "key_id": receipt_body["key_id"],
            "public_key": encode(public_key),
            "issuer": receipt_body["issuer"],
            "evaluator_id": receipt_body["evaluator_id"],
            "tenant_ids": ["default-tenant"],
            "not_before": (issued_at_time - timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "not_after": (issued_at_time + __import__("datetime").timedelta(days=1)).isoformat(timespec="seconds").replace("+00:00", "Z"),
            "revoked_at": None,
        }],
    }
    monkeypatch.setenv("LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON", json.dumps(trust_bundle))
    request_body = {**submission, "signed_receipt": receipt}

    bad_trust_json = json.dumps(trust_bundle).replace(
        '"schema_version": 1',
        '"schema_version": 1, "schema_version": 1',
        1,
    )
    monkeypatch.setenv("LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON", bad_trust_json)
    bad_trust = real_lta_client.post("/v1/evidence", json=request_body, headers=AUTH_HEADERS)
    assert bad_trust.status_code == 503
    assert bad_trust.json()["detail"] == "signed_receipt_trust_bundle_invalid"
    monkeypatch.setenv("LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON", json.dumps(trust_bundle))

    changed_claim = {**request_body, "claim": "A different claim not evaluated by the signer."}
    claim_rejected = real_lta_client.post("/v1/evidence", json=changed_claim, headers=AUTH_HEADERS)
    assert claim_rejected.status_code == 422
    assert claim_rejected.json()["detail"] == "claim_not_bound_to_evaluation_input"

    changed_summary = {**request_body, "evidence_summary": "Tampered summary."}
    summary_rejected = real_lta_client.post("/v1/evidence", json=changed_summary, headers=AUTH_HEADERS)
    assert summary_rejected.status_code == 422
    assert summary_rejected.json()["detail"] == "evidence_summary_not_bound_to_evaluation_input"

    changed_rule = {**request_body, "rule_version": "9.9.9"}
    rule_rejected = real_lta_client.post("/v1/evidence", json=changed_rule, headers=AUTH_HEADERS)
    assert rule_rejected.status_code == 422
    assert rule_rejected.json()["detail"] == "rule_metadata_not_bound_to_rule_definition"

    hmac_log = real_lta_client.app.state.hmac_audit
    original_hmac_verify = hmac_log.verify

    def reject_intake_chain_scan():
        raise AssertionError("evidence intake must not scan the full HMAC chain")

    monkeypatch.setattr(hmac_log, "verify", reject_intake_chain_scan)
    accepted = real_lta_client.post("/v1/evidence", json=request_body, headers=AUTH_HEADERS)
    monkeypatch.setattr(hmac_log, "verify", original_hmac_verify)
    assert accepted.status_code == 201, accepted.text
    accepted_body = accepted.json()
    assert accepted_body["evidence_id"] == submission["evidence_id"]
    assert accepted_body["signed_receipt_verification"]["signature_valid"] is True
    assert accepted_body["signed_receipt_verification"]["claim_truth_verified"] is False
    assert accepted_body["signed_receipt_verification"]["replay_protection"] == "single_configured_audit_database"
    assert accepted_body["hmac_linkage"]["status"] == "pending_reconciliation"
    assert accepted_body["hmac_linkage"]["covered"] is False
    assert accepted_body["hmac_linkage"]["event_id"] > 0
    assert len(accepted_body["hmac_linkage"]["event_mac"]) == 64
    assert accepted_body["hmac_linkage"]["primary_entry_hash"] == accepted_body["entry_hash"]
    assert accepted_body["hmac_linkage"]["event_ref"] == accepted_body["entry_hash"]
    assert accepted_body["hmac_linkage"]["event_id"] > 0
    assert len(accepted_body["hmac_linkage"]["event_mac"]) == 64
    assert accepted_body["hmac_linkage"]["checkpoint"]["id"] == accepted_body["hmac_linkage"]["event_id"]

    replay = real_lta_client.post("/v1/evidence", json=request_body, headers=AUTH_HEADERS)
    assert replay.status_code == 409
    assert replay.json()["detail"] == "signed_receipt_replay"

    listed = real_lta_client.get("/v1/evidence", headers=AUTH_HEADERS)
    assert listed.status_code == 200
    assert len(listed.json()["records"]) == 1
    assert listed.json()["records"][0]["payload"]["signed_receipt"] == receipt
    assert listed.json()["records"][0]["payload"]["evaluator_version_assurance"] == "caller_supplied_unverified"

    exported = real_lta_client.get("/v1/evidence/export", headers=AUTH_HEADERS)
    assert exported.status_code == 200
    exported_rows = [json.loads(line) for line in exported.text.splitlines() if line]
    assert len(exported_rows) == 1
    assert exported_rows[0]["payload"]["signed_receipt"] == receipt
    assert exported_rows[0]["hmac_linkage"]["covered"] is True
    assert exported_rows[0]["hmac_linkage"]["event_mac"] == accepted_body["hmac_linkage"]["event_mac"]
    assert exported_rows[0]["hmac_linkage"]["checkpoint_verification"]["ok"] is True

    # Reconciliation must refuse to attest to primary rows when the primary
    # ledger integrity check fails.
    hmac_log = real_lta_client.app.state.hmac_audit
    ledger = real_lta_client.app.state.audit_ledger
    original_verify_chain = ledger.verify_chain
    original_hmac_verify = hmac_log.verify

    def fail_hmac_verify():
        raise RuntimeError("forced_hmac_verify_failure")

    monkeypatch.setattr(hmac_log, "verify", fail_hmac_verify)
    unavailable_export = real_lta_client.get("/v1/evidence/export", headers=AUTH_HEADERS)
    assert unavailable_export.status_code == 200
    unavailable_rows = [json.loads(line) for line in unavailable_export.text.splitlines() if line]
    assert unavailable_rows[0]["hmac_linkage"]["status"] == "verification_unavailable"
    unavailable_reconcile = real_lta_client.post(
        "/v1/evidence/hmac/reconcile", headers=AUTH_HEADERS
    )
    assert unavailable_reconcile.status_code == 200
    assert unavailable_reconcile.json()["verification_unavailable"] is True
    assert unavailable_reconcile.json()["hmac_links_pending"] == 1
    monkeypatch.setattr(hmac_log, "verify", original_hmac_verify)

    before = hmac_log.verify()["checked"]
    monkeypatch.setattr(ledger, "verify_chain", lambda: (False, 1, 1))
    blocked_repair = real_lta_client.post(
        "/v1/evidence/hmac/reconcile", headers=AUTH_HEADERS
    )
    assert blocked_repair.status_code == 503
    assert blocked_repair.json()["detail"] == "primary_evidence_ledger_unverified"
    assert hmac_log.verify()["checked"] == before
    monkeypatch.setattr(ledger, "verify_chain", original_verify_chain)

    # Reconciliation is safe to rerun and must not append a duplicate HMAC link.
    reconciled = real_lta_client.post("/v1/evidence/hmac/reconcile", headers=AUTH_HEADERS)
    assert reconciled.status_code == 200
    assert reconciled.json()["hmac_links_verified"] == 1
    assert reconciled.json()["hmac_links_pending"] == 0
    assert hmac_log.verify()["checked"] == before

    # A secondary write failure must not undo the primary commit or invite
    # resubmission of a receipt whose nonce has already been consumed.
    second_evidence_id = "integration-signed-evidence-002"
    second_body = {**receipt_body, "evidence_id": second_evidence_id, "nonce": str(uuid.uuid4())}
    second_receipt = {
        "body": second_body,
        "signature": encode(private_key.sign(DOMAIN + rfc8785.dumps(second_body))),
    }
    second_request = {
        **request_body,
        "evidence_id": second_evidence_id,
        "signed_receipt": second_receipt,
    }
    original_record_once = hmac_log.record_once

    def fail_secondary_write(*_args, **_kwargs):
        raise RuntimeError("forced_hmac_link_failure")

    monkeypatch.setattr(hmac_log, "record_once", fail_secondary_write)
    accepted_without_link = real_lta_client.post(
        "/v1/evidence", json=second_request, headers=AUTH_HEADERS
    )
    assert accepted_without_link.status_code == 201
    assert accepted_without_link.json()["hmac_linkage"]["status"] == "pending_reconciliation"
    assert accepted_without_link.json()["hmac_linkage"]["covered"] is False
    monkeypatch.setattr(hmac_log, "record_once", original_record_once)

    repaired = real_lta_client.post("/v1/evidence/hmac/reconcile", headers=AUTH_HEADERS)
    assert repaired.status_code == 200
    assert repaired.json()["hmac_links_verified"] == 2
    assert repaired.json()["hmac_links_pending"] == 0
    duplicate_after_repair = real_lta_client.post(
        "/v1/evidence", json=second_request, headers=AUTH_HEADERS
    )
    assert duplicate_after_repair.status_code == 409
    assert duplicate_after_repair.json()["detail"] == "signed_receipt_replay"

    verified = real_lta_client.get("/v1/evidence/verify", headers=AUTH_HEADERS)
    assert verified.status_code == 200
    assert verified.json()["chain_valid"] is True
    assert verified.json()["secondary_hmac_chain"]["valid"] is True
    assert verified.json()["claim_truth_verified"] is False


def test_strict_json_rejects_duplicate_keys_in_valid_evidence_shape() -> None:
    import json
    from lta.app import SignedEvidenceRequest, _strict_json_loads

    valid_body = {
        "evidence_id": "valid-evidence",
        "claim": "synthetic claim",
        "source_uri": "https://example.invalid/source",
        "source_sha256": "a" * 64,
        "evidence_summary": "synthetic summary",
        "evidence_type": "document",
        "evaluator_id": "test-evaluator",
        "evaluator_version": "1.0.0",
        "evaluator_artifact_sha256": "b" * 64,
        "evaluation_input": {},
        "evaluation_output": {},
        "scoring_configuration": {},
        "signed_receipt": {},
    }
    valid_json = json.dumps(valid_body)
    duplicate_json = valid_json.replace(
        '"evidence_id": "valid-evidence"',
        '"evidence_id": "first", "evidence_id": "valid-evidence"',
        1,
    )

    assert SignedEvidenceRequest.model_validate(_strict_json_loads(valid_json))
    with pytest.raises(ValueError, match="json_duplicate_key"):
        _strict_json_loads(duplicate_json)


def test_signed_evidence_rejects_duplicate_json_keys(
    real_lta_client: TestClient,
) -> None:
    response = real_lta_client.post(
        "/v1/evidence",
        content='{"evidence_id":"first","evidence_id":"second"}',
        headers={**AUTH_HEADERS, "Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert response.json()["detail"] == "invalid_evidence_request"




def test_signed_evidence_operational_config_is_documented() -> None:
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    render_yaml = (root / "render.yaml").read_text(encoding="utf-8")
    documentation = (root / "docs" / "signed-evidence.md").read_text(encoding="utf-8")

    assert "LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON" in render_yaml
    assert "LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON" in documentation
    for endpoint in (
        "POST /v1/evidence",
        "GET /v1/evidence?limit=100",
        "GET /v1/evidence/verify",
        "GET /v1/evidence/export",
        "POST /v1/evidence/hmac/reconcile",
    ):
        assert endpoint in documentation
    assert "Primary-to-HMAC audit linkage" in documentation
    assert "Key rotation, revocation, and rollback" in documentation
    assert "claim_truth_verified: false" in documentation


def test_signed_evidence_rejects_deeply_nested_json(real_lta_client: TestClient) -> None:
    nested = "[" * 1200 + "0" + "]" * 1200
    body = '{"evidence_id":' + nested + "}"
    response = real_lta_client.post(
        "/v1/evidence",
        content=body,
        headers={**AUTH_HEADERS, "Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert response.json()["detail"] == "invalid_evidence_request"


def test_signed_evidence_export_paginates_beyond_1000_records(
    real_lta_client: TestClient,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import json

    app_module = importlib.import_module("lta.app")
    ledger = real_lta_client.app.state.audit_ledger
    cursors: list[int | None] = []

    def list_events_page(*, tenant_id, endpoint, event_type, limit, before_seq_id=None):
        assert tenant_id is None
        assert endpoint == "/v1/evidence"
        assert event_type == "evidence.signed_receipt.accepted"
        assert limit == 1000
        cursors.append(before_seq_id)
        sequence_ids = range(1001, 1, -1) if before_seq_id is None else (1,)
        return [
            {
                "seq_id": sequence_id,
                "tenant_id": "default-tenant",
                "entry_hash": f"{sequence_id:064x}",
                "payload": {"evidence_id": f"evidence-{sequence_id}"},
            }
            for sequence_id in sequence_ids
        ]

    def verified_link(*_args):
        return {"status": "verified", "covered": True}

    monkeypatch.setattr(ledger, "list_events", list_events_page)
    monkeypatch.setattr(app_module, "_evidence_hmac_link", verified_link)

    response = real_lta_client.get("/v1/evidence/export", headers=AUTH_HEADERS)

    assert response.status_code == 200
    rows = [json.loads(line) for line in response.text.splitlines() if line]
    assert len(rows) == 1001
    assert rows[0]["seq_id"] == 1001
    assert rows[-1]["seq_id"] == 1
    assert all(row["hmac_linkage"]["covered"] is True for row in rows)
    assert cursors == [None, 1]
