"""Adversarial tests for externally signed evaluator receipts."""
from __future__ import annotations

import base64
import json
import uuid
from datetime import datetime, timezone

import pytest
import rfc8785
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.signed_receipts import (
    DOMAIN,
    MAX_INPUT_BYTES,
    ReceiptError,
    ReplayStore,
    verify_receipt,
    verify_receipt_json,
)

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


def b64(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def resign(private_key: Ed25519PrivateKey, receipt: dict) -> None:
    receipt["signature"] = b64(
        private_key.sign(DOMAIN + rfc8785.dumps(receipt["body"]))
    )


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
    receipt = {"body": body, "signature": ""}
    resign(private, receipt)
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
    return private, receipt, trust, binding


def verify(case, **kwargs):
    _, receipt, trust, binding = case
    return verify_receipt(receipt, trust, expected_binding=binding, now=NOW, **kwargs)


def test_valid_receipt_verifies_as_signed_statement_only(signed_case):
    result = verify(signed_case)
    assert result["status"] == "verified_signed_receipt"
    assert result["signature_valid"] is True
    assert result["claim_truth_verified"] is False
    assert result["execution_assurance"] == "signed_statement_only"


def test_modified_signed_body_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    receipt["body"]["tenant_id"] = "tenant-b"
    with pytest.raises(ReceiptError, match="trust_scope_denied"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_receipt_cannot_supply_its_own_trust_anchor(signed_case):
    _, receipt, trust, binding = signed_case
    trust["keys"][0]["public_key"] = b64(b"z" * 32)
    with pytest.raises(ReceiptError, match="receipt_signature_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_revoked_key_is_rejected_even_for_historical_receipt(signed_case):
    _, receipt, trust, binding = signed_case
    trust["keys"][0]["revoked_at"] = "2026-12-17T11:58:00Z"
    with pytest.raises(ReceiptError, match="trust_key_revoked"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_receipt_issued_at_or_after_revocation_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    receipt["body"]["issued_at"] = "2026-12-17T11:58:00Z"
    trust["keys"][0]["revoked_at"] = "2026-12-17T11:58:00Z"
    resign(signed_case[0], receipt)
    with pytest.raises(ReceiptError, match="trust_key_revoked"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_expired_at_issuance_key_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    trust["keys"][0]["not_after"] = "2026-12-17T11:58:00Z"
    with pytest.raises(ReceiptError, match="trust_key_outside_validity"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_historical_receipt_remains_valid_after_key_expiry(signed_case):
    _, receipt, trust, binding = signed_case
    later = datetime(2028, 1, 1, tzinfo=timezone.utc)
    result = verify_receipt(receipt, trust, expected_binding=binding, now=later)
    assert result["signature_valid"] is True


def test_timestamp_within_same_second_is_not_false_future(signed_case):
    _, receipt, trust, binding = signed_case
    receipt["body"]["issued_at"] = "2026-12-17T12:00:00.250000Z"
    resign(signed_case[0], receipt)
    current = datetime(2026, 12, 17, 12, 0, 0, 500000, tzinfo=timezone.utc)
    result = verify_receipt(receipt, trust, expected_binding=binding, now=current)
    assert result["signature_valid"] is True


def test_timestamp_one_microsecond_in_future_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    receipt["body"]["issued_at"] = "2026-12-17T12:00:00.000001Z"
    resign(signed_case[0], receipt)
    with pytest.raises(ReceiptError, match="receipt_issued_in_future"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_naive_verification_time_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    with pytest.raises(ReceiptError, match="verification_time_must_include_timezone"):
        verify_receipt(
            receipt, trust, expected_binding=binding,
            now=datetime(2026, 12, 17, 12, 0),
        )


def test_persistent_nonce_ledger_rejects_replay_after_reopen(signed_case, tmp_path):
    _, receipt, trust, binding = signed_case
    path = str(tmp_path / "receipt-nonces.sqlite")
    verify_receipt(
        receipt, trust, expected_binding=binding, now=NOW,
        replay_store=ReplayStore(path),
    )
    with pytest.raises(ReceiptError, match="receipt_replay"):
        verify_receipt(
            receipt, trust, expected_binding=binding, now=NOW,
            replay_store=ReplayStore(path),
        )


@pytest.mark.parametrize("path", ["", "   ", ":memory:"])
def test_replay_store_rejects_nonpersistent_paths(path):
    with pytest.raises(ReceiptError, match="replay_store_must_be_persistent"):
        ReplayStore(path).consume("key", str(uuid.uuid4()))


def test_boolean_receipt_schema_version_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    receipt["body"]["schema_version"] = True
    with pytest.raises(ReceiptError, match="receipt_schema_version_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_boolean_trust_bundle_schema_version_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    trust["schema_version"] = True
    with pytest.raises(ReceiptError, match="trust_bundle_schema_version_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_unicode_binding_is_compared_as_utf8(signed_case):
    private, receipt, trust, binding = signed_case
    receipt["body"]["evidence_id"] = "evidence-☃"
    binding["evidence_id"] = "evidence-☃"
    resign(private, receipt)
    result = verify_receipt(receipt, trust, expected_binding=binding, now=NOW)
    assert result["evidence_binding_valid"] is True


def test_non_string_binding_is_rejected_without_type_error(signed_case):
    _, receipt, trust, binding = signed_case
    binding["evidence_id"] = 123
    with pytest.raises(ReceiptError, match="evidence_binding_invalid:evidence_id"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


@pytest.mark.parametrize("bad_value", ["!!!!", "abcd=", "ab+c", "ab/c"])
def test_noncanonical_or_invalid_base64url_is_rejected(signed_case, bad_value):
    _, receipt, trust, binding = signed_case
    trust["keys"][0]["public_key"] = bad_value
    with pytest.raises(ReceiptError, match="trust_public_key"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_unknown_receipt_fields_are_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    receipt["unexpected"] = "not signed"
    with pytest.raises(ReceiptError, match="receipt_schema_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_oversized_serialized_receipt_is_rejected_before_parsing(signed_case):
    _, receipt, trust, binding = signed_case
    raw_receipt = b" " * (MAX_INPUT_BYTES + 1)
    raw_trust = json.dumps(trust).encode()
    with pytest.raises(ReceiptError, match="receipt_too_large"):
        verify_receipt_json(raw_receipt, raw_trust, expected_binding=binding, now=NOW)


def test_duplicate_json_keys_are_rejected(signed_case):
    _, _, trust, binding = signed_case
    raw_receipt = b'{"body":{},"body":{},"signature":"x"}'
    raw_trust = json.dumps(trust).encode()
    with pytest.raises(ReceiptError, match="json_duplicate_key"):
        verify_receipt_json(raw_receipt, raw_trust, expected_binding=binding, now=NOW)


def test_duplicate_trust_bundle_keys_are_rejected_when_bundle_is_otherwise_valid(signed_case):
    _, receipt, trust, binding = signed_case
    valid_trust_json = json.dumps(trust)
    duplicate_trust_json = valid_trust_json.replace(
        '"schema_version": 1',
        '"schema_version": 1, "schema_version": 1',
        1,
    )

    assert verify_receipt_json(
        json.dumps(receipt).encode(),
        valid_trust_json.encode(),
        expected_binding=binding,
        now=NOW,
    )["signature_valid"] is True
    with pytest.raises(ReceiptError, match="json_duplicate_key"):
        verify_receipt_json(
            json.dumps(receipt).encode(),
            duplicate_trust_json.encode(),
            expected_binding=binding,
            now=NOW,
        )


def test_utf8_bom_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    raw_receipt = b"\xef\xbb\xbf" + json.dumps(receipt).encode()
    with pytest.raises(ReceiptError, match="receipt_bom_not_allowed"):
        verify_receipt_json(
            raw_receipt, json.dumps(trust).encode(),
            expected_binding=binding, now=NOW,
        )


def test_valid_serialized_receipt_verifies(signed_case):
    _, receipt, trust, binding = signed_case
    result = verify_receipt_json(
        json.dumps(receipt).encode(),
        json.dumps(trust).encode(),
        expected_binding=binding,
        now=NOW,
    )
    assert result["signature_valid"] is True


def test_workload_identity_depth_is_bounded(signed_case):
    private, receipt, trust, binding = signed_case
    nested = {}
    cursor = nested
    for _ in range(20):
        cursor["child"] = {}
        cursor = cursor["child"]
    receipt["body"]["workload_identity"] = nested
    resign(private, receipt)
    with pytest.raises(ReceiptError, match="receipt_body_nesting_too_deep"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_duplicate_trust_key_id_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    trust["keys"].append(dict(trust["keys"][0]))
    with pytest.raises(ReceiptError, match="trust_key_missing_or_ambiguous"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)


def test_missing_binding_is_rejected(signed_case):
    _, receipt, trust, binding = signed_case
    del binding["evidence_id"]
    with pytest.raises(ReceiptError, match="evidence_binding_missing:evidence_id"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)

@pytest.mark.parametrize(
    "timestamp",
    ["2026-12-17 11:59:00Z", "2026-12-17T11:59:00.1234567Z", "2026-12-17T11:59:00"],
)
def test_non_rfc3339_or_excess_precision_timestamp_is_rejected(signed_case, timestamp):
    private, receipt, trust, binding = signed_case
    receipt["body"]["issued_at"] = timestamp
    resign(private, receipt)
    with pytest.raises(ReceiptError, match="issued_at_invalid"):
        verify_receipt(receipt, trust, expected_binding=binding, now=NOW)
