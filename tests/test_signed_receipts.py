"""Focused tests for trusted signed evaluator receipts."""
from __future__ import annotations

import base64
from datetime import datetime, timezone
import uuid

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import rfc8785

from app.signed_receipts import DOMAIN, ReceiptError, ReplayStore, verify_receipt


NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


@pytest.fixture
def signed_case():
    private = Ed25519PrivateKey.generate()
    public = private.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    body = {
        "schema_version": 1,
        "algorithm": "Ed25519",
        "issuer": "lta-test-evaluator",
        "key_id": "key-2026-01",
        "evaluator_id": "risk-evaluator",
        "evaluator_artifact_sha256": "a" * 64,
        "evaluation_input_sha256": "b" * 64,
        "evaluation_output_sha256": "c" * 64,
        "scoring_configuration_sha256": "d" * 64,
        "tenant_id": "tenant-a",
        "evidence_id": "evidence-001",
        "source_sha256": None,
        "rule_definition_sha256": None,
        "run_id": "run-001",
        "issued_at": "2026-12-17T11:59:00Z",
        "nonce": str(uuid.uuid4()),
        "workload_identity": {"subject": "test-runner"},
    }
    receipt = {
        "body": body,
        "signature": b64(private.sign(DOMAIN + rfc8785.dumps(body))),
    }
    trust = {
        "schema_version": 1,
        "bundle_id": "test-bundle-v1",
        "keys": [{
            "key_id": "key-2026-01",
            "public_key": b64(public),
            "issuer": "lta-test-evaluator",
            "evaluator_id": "risk-evaluator",
            "tenant_ids": ["tenant-a"],
            "not_before": "2026-01-01T00:00:00Z",
            "not_after": "2027-01-01T00:00:00Z",
            "revoked_at": None,
        }],
    }
    binding = {
        "tenant_id": "tenant-a",
        "evidence_id": "evidence-001",
        "evaluator_id": "risk-evaluator",
        "evaluator_artifact_sha256": "a" * 64,
        "evaluation_input_sha256": "b" * 64,
        "evaluation_output_sha256": "c" * 64,
        "scoring_configuration_sha256": "d" * 64,
    }
    return receipt, trust, binding


def test_valid_receipt_verifies_as_signed_statement_only(signed_case):
    receipt, trust, binding = signed_case
    result = verify_receipt(receipt, trust, expected_binding=binding, now=NOW)
    assert result["status"] == "verified_signed_receipt"
    assert result["signature_valid"] is True
    assert result["claim_truth_verified"] is False
    assert result["execution_assurance"] == "signed_statement_only"


def test_modified_signed_body_is_rejected(signed_case):
    receipt, trust, binding = signed_case
    receipt["body"]["tenant_id"] = "tenant-b"
    with pytest.raises(ReceiptError, match="trust_scope_denied"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_receipt_cannot_supply_its_own_trust_anchor(signed_case):
    receipt, trust, binding = signed_case
    trust["keys"][0]["public_key"] = b64(b"z" * 32)
    with pytest.raises(ReceiptError, match="receipt_signature_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_revoked_key_is_rejected(signed_case):
    receipt, trust, binding = signed_case
    trust["keys"][0]["revoked_at"] = "2026-12-17T11:58:00Z"
    with pytest.raises(ReceiptError, match="trust_key_revoked"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_expired_at_issuance_key_is_rejected(signed_case):
    receipt, trust, binding = signed_case
    trust["keys"][0]["not_after"] = "2026-12-17T11:58:00Z"
    with pytest.raises(ReceiptError, match="trust_key_outside_validity"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_persistent_nonce_ledger_rejects_replay(signed_case, tmp_path):
    receipt, trust, binding = signed_case
    ledger = ReplayStore(str(tmp_path / "receipt-nonces.sqlite"))
    verify_receipt(receipt, trust, expected_binding=binding, now=NOW, replay_store=ledger)
    with pytest.raises(ReceiptError, match="receipt_replay"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW, replay_store=ledger)


def test_unknown_receipt_fields_are_rejected(signed_case):
    receipt, trust, binding = signed_case
    receipt["unexpected"] = "not signed"
    with pytest.raises(ReceiptError, match="receipt_schema_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_historical_receipt_remains_valid_after_key_expiry(signed_case):
    receipt, trust, binding = signed_case
    later = datetime(2028, 1, 1, tzinfo=timezone.utc)
    result = verify_receipt(receipt, trust, expected_binding=binding, now=later)
    assert result["signature_valid"] is True


def test_boolean_receipt_schema_version_is_rejected(signed_case):
    receipt, trust, binding = signed_case
    receipt["body"]["schema_version"] = True
    with pytest.raises(ReceiptError, match="receipt_profile_unsupported"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_boolean_trust_bundle_schema_version_is_rejected(signed_case):
    receipt, trust, binding = signed_case
    trust["schema_version"] = True
    with pytest.raises(ReceiptError, match="trust_bundle_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_empty_replay_store_path_is_rejected():
    with pytest.raises(ReceiptError, match="non-empty persistent"):
        ReplayStore("").consume("key-1", str(uuid.uuid4()))


def test_whitespace_replay_store_path_is_rejected():
    with pytest.raises(ReceiptError, match="non-empty persistent"):
        ReplayStore("   ").consume("key-1", str(uuid.uuid4()))


def test_unicode_binding_mismatch_is_controlled(signed_case):
    receipt, trust, binding = signed_case
    binding["tenant_id"] = "ténant-a"
    with pytest.raises(ReceiptError, match="evidence_binding_mismatch:tenant_id"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_timestamp_precision_is_not_truncated(signed_case):
    receipt, trust, binding = signed_case
    receipt["body"]["issued_at"] = "2026-12-17T12:00:00.100000Z"
    later_in_same_second = datetime(2026, 12, 17, 12, 0, 0, 900000, tzinfo=timezone.utc)
    with pytest.raises(ReceiptError, match="receipt_signature_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=later_in_same_second)


def test_noncanonical_base64url_is_rejected(signed_case):
    receipt, trust, binding = signed_case
    trust["keys"][0]["public_key"] = trust["keys"][0]["public_key"] + "%"
    with pytest.raises(ReceiptError, match="trust_public_key_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_oversized_workload_identity_is_rejected(signed_case):
    receipt, trust, binding = signed_case
    receipt["body"]["workload_identity"] = {"payload": "x" * (9 * 1024)}
    with pytest.raises(ReceiptError, match="workload_identity_too_large"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_oversized_trust_key_collection_is_rejected(signed_case):
    receipt, trust, binding = signed_case
    trust["keys"] = trust["keys"] * 129
    with pytest.raises(ReceiptError, match="trust_bundle_keys_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_trust_bundle_serialized_size_is_bounded(signed_case):
    receipt, trust, binding = signed_case
    key = trust["keys"][0]
    trust["keys"] = [
        {**key, "tenant_ids": ["t" * 256] * 256}
        for _ in range(128)
    ]
    with pytest.raises(ReceiptError, match="trust_bundle_too_large"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)
