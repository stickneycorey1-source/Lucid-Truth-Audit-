
import hashlib

from fastapi.testclient import TestClient

from app.main import app
from app.ledger import audit_ledger
from app.security import rate_limiter


client = TestClient(app)
HEADERS = {"X-API-Key": "evidence-test-key"}

def payload():
    return {
        "claim": "The source supports the stated claim.",
        "source_uri": "https://example.org/source",
        "source_sha256": hashlib.sha256(
            b"example source"
        ).hexdigest(),
        "evidence_summary": "A source passage relevant to the claim.",
        "evidence_type": "document",
        "rule_id": "CLAIM-SUPPORT",
        "rule_version": "1.0.0",
        "test_results": [
            {"test": "source_match", "passed": True}
        ],
        "counterexamples": [
            {"description": "Alternative interpretation", "resolved": False}
        ],
    }


def setup_function():
    import os
    os.environ["LUCID_TENANT_KEYS"] = (
        "evidence_tenant:evidence-test-key:never,"
        "other_tenant:other-test-key:never"
    )
    rate_limiter.reset()


def test_create_and_verify_evidence(tmp_path):
    audit_ledger.reconfigure(str(tmp_path / "evidence.db"))

    response = client.post(
        "/api/v1/evidence",
        json=payload(),
        headers=HEADERS,
    )
    assert response.status_code == 201
    assert response.json()["entry_hash"]

    verified = client.get(
        "/api/v1/evidence/verify",
        headers=HEADERS,
    )
    assert verified.status_code == 200
    assert verified.json()["chain_valid"] is True
    assert verified.json()["checked_records"] == 1
    assert verified.json()["claim_truth_verified"] is False
    assert verified.json()["verification_scope"] == "cryptographic_integrity_only"
    record = response.json()
    assert record["payload"]["conclusion"]["status"] == "inconclusive"
    assert record["payload"]["conclusion_origin"] == "derived"


def test_evidence_is_tenant_isolated(tmp_path):
    audit_ledger.reconfigure(str(tmp_path / "tenant.db"))

    created = client.post(
        "/api/v1/evidence",
        json=payload(),
        headers=HEADERS,
    )
    assert created.status_code == 201

    other = client.get(
        "/api/v1/evidence",
        headers={"X-API-Key": "other-test-key"},
    )
    assert other.status_code == 200
    assert other.json()["records"] == []


def test_evidence_survives_store_recreation(tmp_path):
    from app.evidence_chain import EvidenceChainStore

    db = str(tmp_path / "persistent.db")
    store = EvidenceChainStore(db)
    store.add("tenant_a", payload())

    reopened = EvidenceChainStore(db)
    assert len(reopened.list_records("tenant_a")) == 1
    assert reopened.verify("tenant_a")["chain_valid"] is True


def test_tampered_evidence_is_detected(tmp_path):
    from app.evidence_chain import EvidenceChainStore
    import sqlite3

    db = str(tmp_path / "tamper.db")
    store = EvidenceChainStore(db)
    store.add("tenant_a", payload())

    with sqlite3.connect(db) as conn:
        conn.execute(
            """
            UPDATE evidence_records
            SET payload_json = ?
            WHERE tenant_id = ?
            """,
            ('{"claim":"altered"}', "tenant_a"),
        )

    result = store.verify("tenant_a")
    assert result["chain_valid"] is False


def test_exported_records_can_be_verified_without_database(tmp_path):
    from app.evidence_chain import EvidenceChainStore

    store = EvidenceChainStore(str(tmp_path / "offline.db"))
    store.add("tenant_a", payload())
    second = store.add("tenant_a", payload())
    exported = store.list_records("tenant_a", limit=10)

    result = EvidenceChainStore.verify_records(
        exported,
        expected_record_count=2,
        expected_head_hash=second["entry_hash"],
    )
    assert result["chain_valid"] is True
    assert result["checked_records"] == 2
    assert result["head_hash"] == second["entry_hash"]


def test_export_verifier_detects_truncation_and_tampering(tmp_path):
    from app.evidence_chain import EvidenceChainStore

    store = EvidenceChainStore(str(tmp_path / "offline-tamper.db"))
    store.add("tenant_a", payload())
    second = store.add("tenant_a", payload())
    exported = store.list_records("tenant_a", limit=10)

    truncated = EvidenceChainStore.verify_records(
        exported[:1],
        expected_record_count=2,
        expected_head_hash=second["entry_hash"],
    )
    assert truncated["chain_valid"] is False

    exported[0]["payload"]["claim"] = "altered after export"
    tampered = EvidenceChainStore.verify_records(exported)
    assert tampered["chain_valid"] is False


def test_confidence_requires_a_documented_method():
    response = client.post(
        "/api/v1/evidence",
        json={
            **payload(),
            "conclusion": {
                "status": "supported",
                "rationale": "The tests support the claim.",
                "confidence_score": 0.9,
            },
        },
        headers=HEADERS,
    )
    assert response.status_code == 422



def test_evaluator_reproducibility_manifest_is_bound_and_offline_verifiable(tmp_path):
    from app.evidence_chain import EvidenceChainStore

    store = EvidenceChainStore(str(tmp_path / "evaluator.db"))
    evaluation = {
        **payload(),
        "evaluator_id": "risk-evaluator",
        "evaluator_version": "2.1.0",
        "evaluator_artifact_sha256": hashlib.sha256(b"evaluator-binary").hexdigest(),
        "evaluation_input": {"claim": "The source supports the stated claim.", "sample_size": 4},
        "evaluation_output": {"score": 0.82, "decision": "review"},
        "scoring_configuration": {"threshold": 0.8, "method": "weighted-v1"},
        "evaluation_manifest": {"attestation_method": "forged"},
    }
    created = store.add("tenant_eval", evaluation)
    manifest = created["payload"]["evaluation_manifest"]

    assert manifest["schema_version"] == 1
    assert manifest["attestation_method"] == "caller_asserted"
    assert manifest["evaluator_artifact_sha256"] == evaluation["evaluator_artifact_sha256"]
    assert manifest["execution_recorded_at"] == created["created_at"]

    exported = store.list_records("tenant_eval")
    verified = EvidenceChainStore.verify_records(exported)
    assert verified["chain_valid"] is True

    exported[0]["payload"]["evaluation_output"]["score"] = 0.1
    tampered = EvidenceChainStore.verify_records(exported)
    assert tampered["chain_valid"] is False
    assert "output digest mismatch" in tampered["error"]


def test_evaluator_provenance_requires_complete_metadata():
    response = client.post(
        "/api/v1/evidence",
        json={
            **payload(),
            "evaluator_id": "risk-evaluator",
            "evaluator_version": "2.1.0",
            "evaluation_input": {"claim": "x"},
        },
        headers=HEADERS,
    )
    assert response.status_code == 422


def test_evaluator_provenance_request_creates_bound_manifest(tmp_path):
    audit_ledger.reconfigure(str(tmp_path / "evaluator-api.db"))
    request_payload = {
        **payload(),
        "evaluator_id": "risk-evaluator",
        "evaluator_version": "2.1.0",
        "evaluator_artifact_sha256": hashlib.sha256(b"evaluator-binary").hexdigest(),
        "evaluation_input": {"claim": "The source supports the stated claim."},
        "evaluation_output": {"score": 0.82, "decision": "review"},
        "scoring_configuration": {"threshold": 0.8, "method": "weighted-v1"},
    }
    response = client.post(
        "/api/v1/evidence",
        json=request_payload,
        headers=HEADERS,
    )
    assert response.status_code == 201
    manifest = response.json()["payload"]["evaluation_manifest"]
    assert manifest["attestation_method"] == "caller_asserted"
    assert manifest["evaluation_output_sha256"] == hashlib.sha256(
        b'{"decision":"review","score":0.82}'
    ).hexdigest()


def test_signed_receipt_nonce_and_evidence_append_are_atomic(tmp_path):
    from app.evidence_chain import EvidenceChainStore

    store = EvidenceChainStore(str(tmp_path / "atomic-receipt.db"))
    nonce = ("key-atomic", "00000000-0000-4000-8000-000000000001")
    first = store.add("tenant_a", payload(), evidence_id="evidence-atomic", receipt_nonce=nonce)
    assert first["evidence_id"] == "evidence-atomic"

    import pytest
    with pytest.raises(ValueError, match="receipt_replay"):
        store.add("tenant_a", payload(), evidence_id="evidence-replay", receipt_nonce=nonce)
    records = store.list_records("tenant_a", limit=10)
    assert [item["evidence_id"] for item in records] == ["evidence-atomic"]
    assert store.verify("tenant_a")["chain_valid"] is True


def test_failed_evidence_insert_rolls_back_receipt_nonce(tmp_path):
    from app.evidence_chain import EvidenceChainStore
    import pytest

    store = EvidenceChainStore(str(tmp_path / "atomic-rollback.db"))
    store.add("tenant_a", payload(), evidence_id="already-used")
    nonce = ("key-rollback", "00000000-0000-4000-8000-000000000002")
    with pytest.raises(Exception):
        store.add("tenant_a", payload(), evidence_id="already-used", receipt_nonce=nonce)

    # The failed evidence append must not burn the nonce; a later valid append
    # can consume it in the same transaction as the evidence record.
    created = store.add("tenant_a", payload(), evidence_id="new-evidence", receipt_nonce=nonce)
    assert created["evidence_id"] == "new-evidence"
    assert len(store.list_records("tenant_a", limit=10)) == 2


def test_evidence_endpoint_rejects_duplicate_json_keys(tmp_path):
    audit_ledger.reconfigure(str(tmp_path / "duplicate-json.db"))
    import json
    raw = json.dumps(payload())
    raw = raw.replace('"claim": "The source supports the stated claim."', '"claim": "first", "claim": "second"')
    response = client.post(
        "/api/v1/evidence",
        content=raw,
        headers={**HEADERS, "Content-Type": "application/json"},
    )
    assert response.status_code == 422
    assert response.json()["detail"] == "invalid_evidence_request"
    assert client.get("/api/v1/evidence", headers=HEADERS).json()["records"] == []


def test_signed_evidence_fails_closed_when_trust_bundle_is_malformed(tmp_path, monkeypatch):
    audit_ledger.reconfigure(str(tmp_path / "bad-trust.db"))
    monkeypatch.setenv("LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON", '{"schema_version":1,"schema_version":1}')
    request_payload = {
        **payload(),
        "evidence_id": "signed-evidence-1",
        "signed_receipt": {"body": {}, "signature": "invalid"},
        "evaluator_id": "risk-evaluator",
        "evaluator_version": "1.0.0",
        "evaluator_artifact_sha256": hashlib.sha256(b"artifact").hexdigest(),
        "evaluation_input": {"claim": "x"},
        "evaluation_output": {"result": "y"},
        "scoring_configuration": {"threshold": 0.5},
    }
    response = client.post("/api/v1/evidence", json=request_payload, headers=HEADERS)
    assert response.status_code == 503
    assert response.json()["detail"] == "signed_receipt_trust_bundle_invalid"
    assert client.get("/api/v1/evidence", headers=HEADERS).json()["records"] == []


def test_signed_evidence_fails_closed_when_trust_bundle_schema_is_invalid(tmp_path, monkeypatch):
    audit_ledger.reconfigure(str(tmp_path / "bad-trust-schema.db"))
    monkeypatch.setenv("LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON", '{"schema_version":1,"bundle_id":"broken","keys":[]}')
    request_payload = {
        **payload(),
        "evidence_id": "signed-evidence-invalid-trust",
        "signed_receipt": {"body": {}, "signature": "invalid"},
        "evaluator_id": "risk-evaluator",
        "evaluator_version": "1.0.0",
        "evaluator_artifact_sha256": hashlib.sha256(b"artifact").hexdigest(),
        "evaluation_input": {"claim": "x"},
        "evaluation_output": {"result": "y"},
        "scoring_configuration": {"threshold": 0.5},
    }
    response = client.post("/api/v1/evidence", json=request_payload, headers=HEADERS)
    assert response.status_code == 503
    assert response.json()["detail"] == "signed_receipt_trust_bundle_invalid"
    assert client.get("/api/v1/evidence", headers=HEADERS).json()["records"] == []


def test_signed_receipt_ingestion_verifies_binds_persists_and_rejects_replay(tmp_path, monkeypatch):
    import base64
    import json
    import uuid
    from datetime import datetime, timezone
    import rfc8785
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
    from app.signed_receipts import DOMAIN

    audit_ledger.reconfigure(str(tmp_path / "signed-ingestion.db"))
    private_key = Ed25519PrivateKey.generate()
    public_key = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    encode = lambda value: base64.urlsafe_b64encode(value).decode("ascii").rstrip("=")
    request_payload = {
        **payload(),
        "evidence_id": "signed-evidence-001",
        "evaluator_id": "risk-evaluator",
        "evaluator_version": "1.0.0",
        "evaluator_artifact_sha256": hashlib.sha256(b"evaluator-artifact").hexdigest(),
        "evaluation_input": {"claim": "test claim"},
        "evaluation_output": {"decision": "review", "score": 0.91},
        "scoring_configuration": {"threshold": 0.8},
    }
    digest = lambda value: hashlib.sha256(rfc8785.dumps(value)).hexdigest()
    issued_at = datetime.now(timezone.utc).isoformat(timespec="microseconds").replace("+00:00", "Z")
    body = {
        "schema_version": 1,
        "algorithm": "Ed25519",
        "issuer": "test-evaluator-issuer",
        "key_id": "test-evaluator-key",
        "evaluator_id": request_payload["evaluator_id"],
        "evaluator_artifact_sha256": request_payload["evaluator_artifact_sha256"],
        "evaluation_input_sha256": digest(request_payload["evaluation_input"]),
        "evaluation_output_sha256": digest(request_payload["evaluation_output"]),
        "scoring_configuration_sha256": digest(request_payload["scoring_configuration"]),
        "tenant_id": "evidence_tenant",
        "evidence_id": request_payload["evidence_id"],
        "source_sha256": request_payload["source_sha256"],
        "rule_definition_sha256": None,
        "run_id": "integration-test-run",
        "issued_at": issued_at,
        "nonce": str(uuid.uuid4()),
        "workload_identity": {"subject": "integration-test"},
    }
    receipt = {
        "body": body,
        "signature": encode(private_key.sign(DOMAIN + rfc8785.dumps(body))),
    }
    trust_bundle = {
        "schema_version": 1,
        "bundle_id": "integration-test-bundle",
        "keys": [{
            "key_id": body["key_id"],
            "public_key": encode(public_key),
            "issuer": body["issuer"],
            "evaluator_id": body["evaluator_id"],
            "tenant_ids": ["evidence_tenant"],
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-12-31T23:59:59Z",
            "revoked_at": None,
        }],
    }
    monkeypatch.setenv("LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON", json.dumps(trust_bundle))
    submission = {**request_payload, "signed_receipt": receipt}

    accepted = client.post("/api/v1/evidence", json=submission, headers=HEADERS)
    assert accepted.status_code == 201, accepted.text
    stored = accepted.json()["payload"]
    assert stored["signed_receipt"] == receipt
    assert stored["signed_receipt_verification"]["signature_valid"] is True
    assert stored["signed_receipt_verification"]["claim_truth_verified"] is False

    replay = client.post("/api/v1/evidence", json=submission, headers=HEADERS)
    assert replay.status_code == 422
    assert replay.json()["detail"] == "signed_receipt_replay"
    records = client.get("/api/v1/evidence", headers=HEADERS).json()["records"]
    assert len(records) == 1
