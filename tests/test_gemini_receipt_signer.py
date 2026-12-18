"""Tests for the isolated Gemini receipt-signing core; keys are ephemeral only."""
from __future__ import annotations

import base64
import uuid
from datetime import datetime, timezone

import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.signed_receipts import verify_receipt
from tools.gemini_receipt_signer import (
    GeminiReceiptIdentity,
    GeminiReceiptSigner,
    SigningError,
)

NOW = datetime(2026, 12, 17, 12, 0, tzinfo=timezone.utc)


class EphemeralTestBackend:
    """Test-only backend. Never used by the production application."""

    def __init__(self):
        self._private = Ed25519PrivateKey.generate()

    def sign(self, message: bytes) -> bytes:
        return self._private.sign(message)

    def public_key_bytes(self) -> bytes:
        return self._private.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )


@pytest.fixture
def signer_case():
    backend = EphemeralTestBackend()
    identity = GeminiReceiptIdentity(
        issuer="truvell-gemini-evaluator",
        key_id="test-gemini-key-01",
        evaluator_id="gemini-evaluator",
        tenant_ids=("tenant-a",),
    )
    signer = GeminiReceiptSigner(identity, backend)
    record = {
        "evaluator_artifact_sha256": "a" * 64,
        "evaluation_input_sha256": "b" * 64,
        "evaluation_output_sha256": "c" * 64,
        "scoring_configuration_sha256": "d" * 64,
        "tenant_id": "tenant-a",
        "evidence_id": "evidence-001",
        "source_sha256": None,
        "rule_definition_sha256": None,
        "run_id": "gemini-run-001",
        "workload_identity": {"subject": "test-orchestrator"},
    }
    bundle = {
        "schema_version": 1,
        "bundle_id": "test-gemini-bundle-v1",
        "keys": [signer.trust_bundle_entry(
            not_before=datetime(2026, 1, 1, tzinfo=timezone.utc),
            not_after=datetime(2027, 1, 1, tzinfo=timezone.utc),
        )],
    }
    binding = {
        key: record[key] for key in (
            "tenant_id", "evidence_id", "evaluator_artifact_sha256",
            "evaluation_input_sha256", "evaluation_output_sha256",
            "scoring_configuration_sha256",
        )
    }
    binding["evaluator_id"] = "gemini-evaluator"
    return signer, record, bundle, binding


def test_signer_output_verifies_with_existing_lta_verifier(signer_case):
    signer, record, bundle, binding = signer_case
    receipt = signer.sign_evaluation(
        record, issued_at=NOW, nonce=str(uuid.uuid4())
    )
    result = verify_receipt(receipt, bundle, expected_binding=binding, now=NOW)
    assert result["status"] == "verified_signed_receipt"
    assert result["signer_trusted"] is True
    assert result["execution_assurance"] == "signed_statement_only"
    assert result["claim_truth_verified"] is False


def test_signer_rejects_tenant_outside_identity_scope(signer_case):
    signer, record, _, _ = signer_case
    record["tenant_id"] = "tenant-b"
    with pytest.raises(SigningError, match="signer_tenant_scope_denied"):
        signer.sign_evaluation(record, issued_at=NOW)


def test_signer_rejects_missing_or_extra_record_fields(signer_case):
    signer, record, _, _ = signer_case
    record["unexpected"] = "caller-controlled-extra"
    with pytest.raises(SigningError, match="evaluation_record_schema_invalid"):
        signer.sign_evaluation(record, issued_at=NOW)


def test_signer_rejects_bad_digest(signer_case):
    signer, record, _, _ = signer_case
    record["evaluation_output_sha256"] = "not-a-digest"
    with pytest.raises(SigningError, match="evaluation_output_sha256_invalid"):
        signer.sign_evaluation(record, issued_at=NOW)


def test_signer_rejects_naive_timestamp(signer_case):
    signer, record, _, _ = signer_case
    with pytest.raises(SigningError, match="issued_at_must_include_timezone"):
        signer.sign_evaluation(record, issued_at=datetime(2026, 12, 17, 12, 0))


def test_signer_rejects_non_uuid4_nonce(signer_case):
    signer, record, _, _ = signer_case
    with pytest.raises(SigningError, match="nonce_must_be_canonical_uuid4"):
        signer.sign_evaluation(record, issued_at=NOW, nonce="not-a-uuid")


def test_public_trust_entry_contains_no_private_key(signer_case):
    signer, _, _, _ = signer_case
    entry = signer.trust_bundle_entry(
        not_before=datetime(2026, 1, 1, tzinfo=timezone.utc),
        not_after=datetime(2027, 1, 1, tzinfo=timezone.utc),
    )
    assert set(entry) == {
        "key_id", "public_key", "issuer", "evaluator_id", "tenant_ids",
        "not_before", "not_after", "revoked_at",
    }
    assert "private_key" not in entry
    assert len(base64.urlsafe_b64decode(entry["public_key"] + "==")) == 32


def test_backend_must_return_exact_ed25519_signature_length(signer_case):
    signer, record, _, _ = signer_case

    class BrokenBackend:
        def sign(self, message):
            return b"short"
        def public_key_bytes(self):
            return b"x" * 32

    broken = GeminiReceiptSigner(signer.identity, BrokenBackend())
    with pytest.raises(SigningError, match="signing_backend_returned_invalid_signature"):
        broken.sign_evaluation(record, issued_at=NOW)
