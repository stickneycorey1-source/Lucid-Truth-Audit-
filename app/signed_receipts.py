"""Verification of externally signed evaluator execution receipts.

LTA accepts only Ed25519 receipts anchored by an explicitly supplied trust
bundle. The receipt signature is a verifiable signer statement, not proof of
correct evaluator behavior or trusted hardware execution.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
from datetime import datetime, timezone
from typing import Any, Dict, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


DOMAIN_SEPARATOR = b"LTA-SIGNED-EVALUATOR-RECEIPT\x00v1\x00"
MAX_RECEIPT_BYTES = 16_384
MAX_TRUST_BUNDLE_BYTES = 262_144
MAX_TRUST_BUNDLE_KEYS = 1_024
_TRUST_BUNDLE_FIELDS = {"schema_version", "bundle_id", "keys"}
_TRUST_KEY_FIELDS = {
    "key_id", "public_key", "evaluator_id", "tenant_ids",
    "not_before", "not_after", "revoked",
}
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
_NONCE_RE = re.compile(r"^[A-Za-z0-9_-]{16,128}$")
_BODY_FIELDS = {
    "schema_version",
    "canonicalization",
    "algorithm",
    "evaluator_id",
    "evaluator_version",
    "key_id",
    "tenant_id",
    "evidence_id",
    "claim_sha256",
    "evaluator_artifact_sha256",
    "evaluation_input_sha256",
    "evaluation_output_sha256",
    "scoring_configuration_sha256",
    "source_sha256",
    "rule_definition_sha256",
    "run_id",
    "issued_at",
    "nonce",
    "environment",
}


def canonical_receipt_bytes(body: Dict[str, Any]) -> bytes:
    """Return the versioned, domain-separated bytes covered by Ed25519."""
    encoded = json.dumps(
        body,
        sort_keys=True,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
    ).encode("utf-8")
    return DOMAIN_SEPARATOR + encoded


def _parse_time(value: Any) -> Optional[datetime]:
    if not isinstance(value, str) or not value:
        return None
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(timezone.utc)


def _failure(reason: str) -> Dict[str, Any]:
    return {
        "status": "invalid_receipt",
        "signature_valid": False,
        "signer_trusted": False,
        "evidence_binding_valid": False,
        "execution_assurance": "signed_statement_only",
        "claim_truth_verified": False,
        "reason_code": reason,
    }


def verify_signed_receipt(
    receipt: Any,
    trust_bundle: Any,
    *,
    tenant_id: str,
    evidence_id: str,
    payload: Dict[str, Any],
    now: Optional[datetime] = None,
) -> Dict[str, Any]:
    """Verify receipt structure, trust scope, Ed25519 signature and payload binding.

    Trust bundle format:
      {"schema_version": 1, "bundle_id": "...", "keys": [{
        "key_id": "...", "public_key": "<base64 raw Ed25519 public key>",
        "evaluator_id": "...", "tenant_ids": ["..."],
        "not_before": "<RFC3339>", "not_after": "<RFC3339>",
        "revoked": false
      }]}
    """
    if not isinstance(receipt, dict) or set(receipt) != {"body", "signature"}:
        return _failure("malformed_receipt_envelope")
    body = receipt.get("body")
    signature_text = receipt.get("signature")
    if not isinstance(body, dict) or set(body) != _BODY_FIELDS:
        return _failure("malformed_receipt_body")
    if not isinstance(signature_text, str) or len(signature_text) > 256:
        return _failure("malformed_signature")
    try:
        encoded_size = len(json.dumps(receipt, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError):
        return _failure("non_json_receipt")
    if encoded_size > MAX_RECEIPT_BYTES:
        return _failure("receipt_too_large")

    if type(body.get("schema_version")) is not int or body.get("schema_version") != 1 or body.get("canonicalization") != "lta-json-sort-v1":
        return _failure("unsupported_receipt_version")
    if body.get("algorithm") != "Ed25519":
        return _failure("unsupported_algorithm")
    if body.get("tenant_id") != tenant_id or body.get("evidence_id") != evidence_id:
        return _failure("tenant_or_evidence_context_mismatch")
    if not all(isinstance(body.get(k), str) and body[k] for k in (
        "evaluator_id", "evaluator_version", "key_id", "run_id"
    )):
        return _failure("missing_identity_fields")
    if not _NONCE_RE.fullmatch(body.get("nonce", "")):
        return _failure("invalid_nonce")
    issued_at = _parse_time(body.get("issued_at"))
    if issued_at is None:
        return _failure("invalid_issued_at")
    verification_time = now or datetime.now(timezone.utc)
    if verification_time.tzinfo is None:
        return _failure("invalid_verification_time")
    if issued_at > verification_time.astimezone(timezone.utc).replace(microsecond=0):
        return _failure("receipt_issued_in_future")

    for field in (
        "claim_sha256",
        "evaluator_artifact_sha256",
        "evaluation_input_sha256",
        "evaluation_output_sha256",
        "scoring_configuration_sha256",
        "source_sha256",
    ):
        if not isinstance(body.get(field), str) or not _SHA256_RE.fullmatch(body[field]):
            return _failure("invalid_digest_" + field)

    optional_digest = body.get("rule_definition_sha256")
    if optional_digest is not None and (
        not isinstance(optional_digest, str) or not _SHA256_RE.fullmatch(optional_digest)
    ):
        return _failure("invalid_digest_rule_definition_sha256")
    if body.get("environment") is not None and not isinstance(body["environment"], dict):
        return _failure("invalid_environment_claims")

    try:
        trust_bundle_size = len(
            json.dumps(trust_bundle, ensure_ascii=False, allow_nan=False).encode("utf-8")
        )
    except (TypeError, ValueError):
        trust_bundle_size = MAX_TRUST_BUNDLE_BYTES + 1
    if (
        not isinstance(trust_bundle, dict)
        or set(trust_bundle) != _TRUST_BUNDLE_FIELDS
        or type(trust_bundle.get("schema_version")) is not int
        or trust_bundle.get("schema_version") != 1
        or not isinstance(trust_bundle.get("bundle_id"), str)
        or not trust_bundle["bundle_id"].strip()
        or trust_bundle_size > MAX_TRUST_BUNDLE_BYTES
    ):
        return {
            **_failure("missing_or_invalid_trust_bundle"),
            "status": "unverified_missing_trust",
        }
    keys = trust_bundle.get("keys")
    if not isinstance(keys, list) or not 1 <= len(keys) <= MAX_TRUST_BUNDLE_KEYS:
        return {
            **_failure("missing_or_invalid_trust_bundle"),
            "status": "unverified_missing_trust",
        }
    key_ids = []
    for entry in keys:
        if (
            not isinstance(entry, dict)
            or set(entry) != _TRUST_KEY_FIELDS
            or not isinstance(entry.get("key_id"), str)
            or not entry["key_id"].strip()
            or not isinstance(entry.get("evaluator_id"), str)
            or not entry["evaluator_id"].strip()
            or type(entry.get("revoked")) is not bool
            or not isinstance(entry.get("tenant_ids"), list)
            or not entry["tenant_ids"]
            or any(not isinstance(value, str) or not value.strip() for value in entry["tenant_ids"])
            or len(set(entry["tenant_ids"])) != len(entry["tenant_ids"])
        ):
            return {
                **_failure("missing_or_invalid_trust_bundle"),
                "status": "unverified_missing_trust",
            }
        key_ids.append(entry["key_id"])
    if len(set(key_ids)) != len(key_ids):
        return _failure("unknown_or_ambiguous_key")
    matches = [entry for entry in keys if entry["key_id"] == body["key_id"]]
    if len(matches) != 1:
        return _failure("unknown_or_ambiguous_key")
    key_entry = matches[0]
    if key_entry["revoked"]:
        return _failure("signing_key_revoked")
    if key_entry.get("evaluator_id") != body["evaluator_id"]:
        return _failure("evaluator_scope_mismatch")
    tenant_ids = key_entry.get("tenant_ids")
    if not isinstance(tenant_ids, list) or tenant_id not in tenant_ids:
        return _failure("tenant_scope_mismatch")

    not_before = _parse_time(key_entry.get("not_before"))
    not_after = _parse_time(key_entry.get("not_after"))
    if not_before is None or not_after is None or not_before > not_after:
        return _failure("invalid_key_validity_window")
    if issued_at < not_before or issued_at > not_after:
        return _failure("receipt_outside_key_validity")

    try:
        public_key_bytes = base64.b64decode(key_entry.get("public_key", ""), validate=True)
        if len(public_key_bytes) != 32:
            return _failure("invalid_public_key")
        signature = base64.b64decode(signature_text, validate=True)
        if len(signature) != 64:
            return _failure("invalid_signature_encoding")
        public_key = Ed25519PublicKey.from_public_bytes(public_key_bytes)
        public_key.verify(signature, canonical_receipt_bytes(body))
    except (ValueError, TypeError, binascii.Error):
        return _failure("invalid_signature_encoding")
    except InvalidSignature:
        return _failure("signature_verification_failed")

    claim_digest = hashlib.sha256(str(payload.get("claim", "")).encode("utf-8")).hexdigest()
    expected_values = {
        "claim_sha256": claim_digest,
        "evaluator_artifact_sha256": payload.get("evaluator_artifact_sha256"),
        "evaluation_input_sha256": hashlib.sha256(
            json.dumps(payload.get("evaluation_input"), sort_keys=True, ensure_ascii=False,
                       allow_nan=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "evaluation_output_sha256": hashlib.sha256(
            json.dumps(payload.get("evaluation_output"), sort_keys=True, ensure_ascii=False,
                       allow_nan=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "scoring_configuration_sha256": hashlib.sha256(
            json.dumps(payload.get("scoring_configuration"), sort_keys=True, ensure_ascii=False,
                       allow_nan=False, separators=(",", ":")).encode("utf-8")
        ).hexdigest(),
        "source_sha256": payload.get("source_sha256"),
        "rule_definition_sha256": payload.get("rule_definition_sha256"),
    }
    for field, expected in expected_values.items():
        actual = body.get(field)
        if expected is None:
            if actual is not None:
                return _failure("evidence_binding_mismatch_" + field)
        elif not isinstance(actual, str) or not hmac.compare_digest(actual, str(expected).lower()):
            return _failure("evidence_binding_mismatch_" + field)

    if body.get("evaluator_id") != payload.get("evaluator_id"):
        return _failure("evidence_binding_mismatch_evaluator_id")
    if body.get("evaluator_version") != payload.get("evaluator_version"):
        return _failure("evidence_binding_mismatch_evaluator_version")

    return {
        "status": "verified_signed_receipt",
        "signature_valid": True,
        "signer_trusted": True,
        "evidence_binding_valid": True,
        "execution_assurance": "signed_statement_only",
        "claim_truth_verified": False,
        "reason_code": "verified",
        "trust_bundle_id": str(trust_bundle.get("bundle_id", "unspecified")),
        "key_id": body["key_id"],
        "nonce_replay_checked": False,
    }
