import base64
import hashlib
import json
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.signed_receipts import canonical_receipt_bytes, verify_signed_receipt


def _payload():
    return {
        "evaluator_id": "risk-evaluator",
        "evaluator_version": "2.1.0",
        "evaluator_artifact_sha256": hashlib.sha256(b"artifact").hexdigest(),
        "evaluation_input": {"claim": "example", "sample_size": 4},
        "evaluation_output": {"score": 0.82, "decision": "review"},
        "scoring_configuration": {"threshold": 0.8, "method": "weighted-v1"},
        "source_sha256": hashlib.sha256(b"source").hexdigest(),
        "source_uri": "https://example.test/source",
        "claim": "The claim",
        "rule_definition_sha256": None,
    }


def _digest(value):
    return hashlib.sha256(
        json.dumps(value, sort_keys=True, ensure_ascii=False,
                   allow_nan=False, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _signed_fixture():
    private_key = Ed25519PrivateKey.generate()
    public_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    payload = _payload()
    body = {
        "schema_version": 1,
        "canonicalization": "lta-json-sort-v1",
        "algorithm": "Ed25519",
        "evaluator_id": "risk-evaluator",
        "evaluator_version": "2.1.0",
        "key_id": "risk-evaluator-key-2026-01",
        "tenant_id": "tenant-a",
        "evidence_id": "evidence-001",
        "claim_sha256": hashlib.sha256(b"The claim").hexdigest(),
        "evaluator_artifact_sha256": payload["evaluator_artifact_sha256"],
        "evaluation_input_sha256": _digest(payload["evaluation_input"]),
        "evaluation_output_sha256": _digest(payload["evaluation_output"]),
        "scoring_configuration_sha256": _digest(payload["scoring_configuration"]),
        "source_sha256": payload["source_sha256"],
        "rule_definition_sha256": None,
        "run_id": "run-0001",
        "issued_at": "2026-12-04T20:00:00+00:00",
        "nonce": "nonce_value_1234567890",
        "environment": {"runtime": "test"},
    }
    signature = private_key.sign(canonical_receipt_bytes(body))
    receipt = {"body": body, "signature": base64.b64encode(signature).decode("ascii")}
    trust_bundle = {
        "schema_version": 1,
        "bundle_id": "test-trust-bundle-v1",
        "keys": [{
            "key_id": body["key_id"],
            "public_key": base64.b64encode(public_bytes).decode("ascii"),
            "evaluator_id": body["evaluator_id"],
            "tenant_ids": ["tenant-a"],
            "not_before": "2026-01-01T00:00:00+00:00",
            "not_after": "2027-01-01T00:00:00+00:00",
            "revoked": False,
        }],
    }
    return receipt, trust_bundle, payload


def test_valid_signed_receipt_verifies_and_does_not_claim_truth():
    receipt, trust, payload = _signed_fixture()
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["status"] == "verified_signed_receipt"
    assert result["signature_valid"] is True
    assert result["signer_trusted"] is True
    assert result["evidence_binding_valid"] is True
    assert result["claim_truth_verified"] is False
    assert result["nonce_replay_checked"] is False


def test_signature_tampering_is_rejected():
    receipt, trust, payload = _signed_fixture()
    receipt["body"]["run_id"] = "forged-run"
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["status"] == "invalid_receipt"
    assert result["reason_code"] == "signature_verification_failed"


def test_wrong_tenant_is_rejected():
    receipt, trust, payload = _signed_fixture()
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-b", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["reason_code"] == "tenant_or_evidence_context_mismatch"


def test_revoked_key_is_rejected():
    receipt, trust, payload = _signed_fixture()
    trust["keys"][0]["revoked"] = True
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["reason_code"] == "signing_key_revoked"


def test_missing_trust_bundle_is_unverified_not_valid():
    receipt, _, payload = _signed_fixture()
    result = verify_signed_receipt(
        receipt, None, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["status"] == "unverified_missing_trust"
    assert result["signature_valid"] is False


def test_payload_digest_mismatch_is_rejected():
    receipt, trust, payload = _signed_fixture()
    payload["evaluation_output"]["score"] = 0.1
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["reason_code"] == "evidence_binding_mismatch_evaluation_output_sha256"


def test_unknown_receipt_fields_are_rejected():
    receipt, trust, payload = _signed_fixture()
    receipt["body"]["caller_public_key"] = "untrusted"
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["reason_code"] == "malformed_receipt_body"



def test_evidence_store_rejects_signed_receipt_without_trust_bundle(tmp_path, monkeypatch):
    from app.evidence_chain import EvidenceChainStore

    receipt, _, payload = _signed_fixture()
    monkeypatch.delenv("LTA_EVALUATOR_TRUST_BUNDLE_JSON", raising=False)
    store = EvidenceChainStore(str(tmp_path / "missing-trust.db"))
    with pytest.raises(ValueError, match="requires LTA_EVALUATOR_TRUST_BUNDLE_JSON"):
        store.add("tenant-a", {**payload, "signed_execution_receipt": receipt})


def test_evidence_store_binds_and_offline_verifies_signed_receipt(tmp_path, monkeypatch):
    from app.evidence_chain import EvidenceChainStore

    receipt, trust_bundle, payload = _signed_fixture()
    monkeypatch.setenv("LTA_EVALUATOR_TRUST_BUNDLE_JSON", json.dumps(trust_bundle))
    store = EvidenceChainStore(str(tmp_path / "signed-evidence.db"))
    created = store.add(
        "tenant-a",
        {**payload, "signed_execution_receipt": receipt},
    )

    assert created["evidence_id"] == "evidence-001"
    assert created["payload"]["signed_execution_receipt"] == receipt
    assert created["payload"]["signed_execution_receipt_verification"]["status"] == "verified_signed_receipt"
    assert created["payload"]["signed_execution_receipt_verification"]["nonce_replay_checked"] is True
    assert created["payload"]["signed_execution_receipt_verification"]["nonce_replay_scope"] == "local_evidence_store"
    with pytest.raises(ValueError, match="nonce has already been used"):
        store.add("tenant-a", {**payload, "signed_execution_receipt": receipt})

    exported = store.list_records("tenant-a")
    verified = EvidenceChainStore.verify_records(exported, trust_bundle=trust_bundle)
    assert verified["chain_valid"] is True
    assert verified["signed_receipts"][0]["status"] == "verified_signed_receipt"

    untrusted = EvidenceChainStore.verify_records(exported)
    assert untrusted["chain_valid"] is True
    assert untrusted["signed_receipts"][0]["status"] == "unverified_missing_trust"



def test_expired_key_is_rejected():
    receipt, trust, payload = _signed_fixture()
    trust["keys"][0]["not_after"] = "2026-12-03T23:59:59Z"
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload, now=datetime(2026, 12, 4, 21, 0, tzinfo=timezone.utc),
    )
    assert result["reason_code"] == "receipt_outside_key_validity"


def test_not_yet_valid_key_is_rejected():
    receipt, trust, payload = _signed_fixture()
    trust["keys"][0]["not_before"] = "2026-12-05T00:00:00Z"
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload, now=datetime(2026, 12, 4, 21, 0, tzinfo=timezone.utc),
    )
    assert result["reason_code"] == "receipt_outside_key_validity"


def test_tenant_not_in_trust_key_scope_is_rejected():
    receipt, trust, payload = _signed_fixture()
    trust["keys"][0]["tenant_ids"] = ["tenant-b"]
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["reason_code"] == "tenant_scope_mismatch"


def test_malformed_trust_bundle_is_unverified():
    receipt, trust, payload = _signed_fixture()
    trust["keys"] = "not-a-list"
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["status"] == "unverified_missing_trust"
    assert result["reason_code"] == "missing_or_invalid_trust_bundle"


def test_future_dated_receipt_is_rejected():
    receipt, trust, payload = _signed_fixture()
    receipt["body"]["issued_at"] = "2026-12-05T00:00:00Z"
    # The receipt signature is intentionally not regenerated after mutation.
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
        now=datetime(2026, 12, 4, 21, 0, tzinfo=timezone.utc),
    )
    assert result["reason_code"] == "receipt_issued_in_future"


def test_concurrent_same_nonce_is_accepted_only_once(tmp_path, monkeypatch):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier

    from app.evidence_chain import EvidenceChainStore

    receipt, trust_bundle, payload = _signed_fixture()
    monkeypatch.setenv("LTA_EVALUATOR_TRUST_BUNDLE_JSON", json.dumps(trust_bundle))
    db_path = str(tmp_path / "shared-signed-evidence.db")
    stores = [EvidenceChainStore(db_path), EvidenceChainStore(db_path)]
    barrier = Barrier(2)

    def attempt(store):
        barrier.wait(timeout=5)
        try:
            store.add("tenant-a", {**payload, "signed_execution_receipt": receipt})
            return "accepted"
        except ValueError as exc:
            assert "nonce has already been used" in str(exc)
            return "rejected"

    with ThreadPoolExecutor(max_workers=2) as pool:
        outcomes = list(pool.map(attempt, stores))

    assert sorted(outcomes) == ["accepted", "rejected"]
    assert len(stores[0].list_records("tenant-a")) == 1



def test_trust_bundle_rejects_non_boolean_revocation_flag():
    receipt, trust, payload = _signed_fixture()
    trust["keys"][0]["revoked"] = "false"
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["status"] == "unverified_missing_trust"
    assert result["reason_code"] == "missing_or_invalid_trust_bundle"


def test_trust_bundle_rejects_unknown_top_level_fields():
    receipt, trust, payload = _signed_fixture()
    trust["caller_public_key"] = trust["keys"][0]["public_key"]
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["status"] == "unverified_missing_trust"


def test_trust_bundle_rejects_duplicate_key_ids():
    receipt, trust, payload = _signed_fixture()
    trust["keys"].append(dict(trust["keys"][0]))
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["reason_code"] == "unknown_or_ambiguous_key"


def test_trust_bundle_rejects_empty_or_duplicate_tenant_scopes():
    receipt, trust, payload = _signed_fixture()
    trust["keys"][0]["tenant_ids"] = ["tenant-a", "tenant-a"]
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["status"] == "unverified_missing_trust"


def test_trust_bundle_rejects_oversized_bundle():
    receipt, trust, payload = _signed_fixture()
    trust["bundle_id"] = "x" * 300_000
    result = verify_signed_receipt(
        receipt, trust, tenant_id="tenant-a", evidence_id="evidence-001",
        payload=payload,
    )
    assert result["status"] == "unverified_missing_trust"
    assert result["reason_code"] == "missing_or_invalid_trust_bundle"
