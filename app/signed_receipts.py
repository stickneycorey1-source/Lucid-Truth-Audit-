"""Verification of externally signed evaluator execution receipts.

This module verifies attribution to an enrolled Ed25519 key. It does not prove
that an artifact actually executed, that the host was uncompromised, or that
an evaluation claim is true.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import re
import sqlite3
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping, Optional

import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

DOMAIN = b"LTA-SIGNED-EVALUATOR-RECEIPT\x00v1\x00"
MAX_RECEIPT_BYTES = 64 * 1024
MAX_TRUST_BUNDLE_BYTES = 64 * 1024
MAX_TRUST_KEYS = 128
MAX_TENANTS_PER_KEY = 256
MAX_IDENTIFIER_LENGTH = 256
MAX_WORKLOAD_IDENTITY_BYTES = 8 * 1024
B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
BODY_FIELDS = {
    "schema_version", "algorithm", "issuer", "key_id", "evaluator_id",
    "evaluator_artifact_sha256", "evaluation_input_sha256",
    "evaluation_output_sha256", "scoring_configuration_sha256",
    "tenant_id", "evidence_id", "source_sha256", "rule_definition_sha256",
    "run_id", "issued_at", "nonce", "workload_identity",
}
RECEIPT_FIELDS = {"body", "signature"}
KEY_FIELDS = {
    "key_id", "public_key", "issuer", "evaluator_id", "tenant_ids",
    "not_before", "not_after", "revoked_at",
}


class ReceiptError(ValueError):
    """A supplied receipt is malformed, untrusted, or cryptographically invalid."""


@dataclass(frozen=True)
class ReplayStore:
    """Persistent SQLite nonce ledger; uniqueness is enforced transactionally."""
    path: str

    def consume(self, key_id: str, nonce: str) -> None:
        if not isinstance(self.path, str) or not self.path.strip() or self.path == ":memory:":
            raise ReceiptError("Replay store must use a non-empty persistent file path")
        Path(self.path).parent.mkdir(parents=True, exist_ok=True)
        with sqlite3.connect(self.path, timeout=15) as conn:
            conn.execute("PRAGMA busy_timeout=15000")
            conn.execute(
                "CREATE TABLE IF NOT EXISTS receipt_nonces ("
                "key_id TEXT NOT NULL, nonce TEXT NOT NULL, consumed_at TEXT NOT NULL,"
                "PRIMARY KEY(key_id, nonce))"
            )
            try:
                conn.execute(
                    "INSERT INTO receipt_nonces(key_id, nonce, consumed_at) "
                    "VALUES (?, ?, ?)",
                    (key_id, nonce, datetime.now(timezone.utc).isoformat()),
                )
            except sqlite3.IntegrityError as exc:
                raise ReceiptError("receipt_replay") from exc


def _timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str):
        raise ReceiptError(f"{field}_invalid")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise ReceiptError(f"{field}_invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReceiptError(f"{field}_must_include_timezone")
    return parsed.astimezone(timezone.utc)


def _decode_b64(value: Any, field: str, expected_length: int) -> bytes:
    if (not isinstance(value, str) or not value or "=" in value
            or len(value) % 4 == 1 or not B64URL_RE.fullmatch(value)):
        raise ReceiptError(f"{field}_invalid")
    try:
        raw = base64.b64decode(value + "=" * (-len(value) % 4), altchars=b"-_", validate=True)
    except (ValueError, binascii.Error) as exc:
        raise ReceiptError(f"{field}_invalid") from exc
    if len(raw) != expected_length or base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=") != value:
        raise ReceiptError(f"{field}_invalid_length")
    return raw


def _validate_body(body: Any) -> None:
    if not isinstance(body, dict) or set(body) != BODY_FIELDS:
        raise ReceiptError("receipt_body_schema_invalid")
    if type(body["schema_version"]) is not int or body["schema_version"] != 1 or body["algorithm"] != "Ed25519":
        raise ReceiptError("receipt_profile_unsupported")
    for field in (
        "issuer", "key_id", "evaluator_id", "tenant_id", "evidence_id", "run_id"
    ):
        if (not isinstance(body[field], str) or not body[field].strip()
                or len(body[field]) > MAX_IDENTIFIER_LENGTH):
            raise ReceiptError(f"{field}_invalid")
    for field in (
        "evaluator_artifact_sha256", "evaluation_input_sha256",
        "evaluation_output_sha256", "scoring_configuration_sha256",
    ):
        if not isinstance(body[field], str) or not DIGEST_RE.fullmatch(body[field]):
            raise ReceiptError(f"{field}_invalid")
    for field in ("source_sha256", "rule_definition_sha256"):
        value = body[field]
        if value is not None and (
            not isinstance(value, str) or not DIGEST_RE.fullmatch(value)
        ):
            raise ReceiptError(f"{field}_invalid")
    try:
        parsed_nonce = uuid.UUID(body["nonce"])
    except (ValueError, TypeError, AttributeError) as exc:
        raise ReceiptError("nonce_invalid") from exc
    if parsed_nonce.version != 4 or str(parsed_nonce) != body["nonce"]:
        raise ReceiptError("nonce_must_be_canonical_uuid4")
    _timestamp(body["issued_at"], "issued_at")
    workload_identity = body["workload_identity"]
    if workload_identity is not None and not isinstance(workload_identity, dict):
        raise ReceiptError("workload_identity_invalid")
    if workload_identity is not None:
        try:
            workload_bytes = rfc8785.dumps(workload_identity)
        except (TypeError, ValueError) as exc:
            raise ReceiptError("workload_identity_invalid") from exc
        if len(workload_bytes) > MAX_WORKLOAD_IDENTITY_BYTES:
            raise ReceiptError("workload_identity_too_large")
    try:
        rfc8785.dumps(body)
    except (TypeError, ValueError) as exc:
        raise ReceiptError("receipt_body_not_jcs_compatible") from exc


def verify_receipt(
    receipt: Mapping[str, Any],
    trust_bundle: Mapping[str, Any],
    *,
    expected_binding: Mapping[str, str],
    now: Optional[datetime] = None,
    replay_store: Optional[ReplayStore] = None,
) -> dict[str, Any]:
    """Verify receipt against an independently provisioned trust bundle.

    expected_binding must include tenant_id, evidence_id, evaluator_id and the
    four required SHA-256 digest fields. Optional source/rule digests are checked
    when present in expected_binding. Replay protection is only global to the
    supplied persistent SQLite database.
    """
    if not isinstance(receipt, Mapping) or set(receipt) != RECEIPT_FIELDS:
        raise ReceiptError("receipt_schema_invalid")
    body = receipt["body"]
    _validate_body(body)
    if not isinstance(receipt["signature"], str) or len(receipt["signature"]) > 128:
        raise ReceiptError("receipt_signature_invalid")
    try:
        receipt_bytes = rfc8785.dumps(receipt)
    except (TypeError, ValueError) as exc:
        raise ReceiptError("receipt_schema_invalid") from exc
    if len(receipt_bytes) > MAX_RECEIPT_BYTES:
        raise ReceiptError("receipt_too_large")
    if (not isinstance(trust_bundle, Mapping)
            or type(trust_bundle.get("schema_version")) is not int
            or trust_bundle.get("schema_version") != 1):
        raise ReceiptError("trust_bundle_invalid")
    keys = trust_bundle.get("keys")
    if not isinstance(keys, list) or len(keys) > MAX_TRUST_KEYS:
        raise ReceiptError("trust_bundle_keys_invalid")
    if not isinstance(trust_bundle.get("bundle_id"), str) or not trust_bundle["bundle_id"].strip() or len(trust_bundle["bundle_id"]) > MAX_IDENTIFIER_LENGTH:
        raise ReceiptError("trust_bundle_invalid")
    for candidate in keys:
        if not isinstance(candidate, dict):
            raise ReceiptError("trust_key_schema_invalid")
        for field in ("key_id", "issuer", "evaluator_id", "public_key", "not_before", "not_after"):
            value = candidate.get(field)
            if not isinstance(value, str) or not value.strip() or len(value) > MAX_IDENTIFIER_LENGTH:
                raise ReceiptError("trust_key_schema_invalid")
        tenants = candidate.get("tenant_ids")
        if not isinstance(tenants, list) or len(tenants) > MAX_TENANTS_PER_KEY:
            raise ReceiptError("trust_key_tenant_scope_invalid")
        if any(not isinstance(tenant, str) or not tenant.strip() or len(tenant) > MAX_IDENTIFIER_LENGTH for tenant in tenants):
            raise ReceiptError("trust_key_tenant_scope_invalid")
    try:
        trust_bundle_bytes = rfc8785.dumps(trust_bundle)
    except (TypeError, ValueError) as exc:
        raise ReceiptError("trust_bundle_invalid") from exc
    if len(trust_bundle_bytes) > MAX_TRUST_BUNDLE_BYTES:
        raise ReceiptError("trust_bundle_too_large")
    matches = [item for item in keys if item.get("key_id") == body["key_id"]]
    if len(matches) != 1:
        raise ReceiptError("trust_key_missing_or_ambiguous")
    key = matches[0]
    if set(key) != KEY_FIELDS:
        raise ReceiptError("trust_key_schema_invalid")
    if (key["evaluator_id"] != body["evaluator_id"]
            or key["key_id"] != body["key_id"]
            or key["issuer"] != body["issuer"]):
        raise ReceiptError("trust_identity_mismatch")
    tenant_ids = key["tenant_ids"]
    if not isinstance(tenant_ids, list) or body["tenant_id"] not in tenant_ids:
        raise ReceiptError("trust_scope_denied")

    issued = _timestamp(body["issued_at"], "issued_at")
    current = (now or datetime.now(timezone.utc)).astimezone(timezone.utc)
    not_before = _timestamp(key["not_before"], "key_not_before")
    not_after = _timestamp(key["not_after"], "key_not_after")
    if issued < not_before or issued > not_after:
        raise ReceiptError("trust_key_outside_validity")
    revoked_at = key["revoked_at"]
    if revoked_at is not None and current >= _timestamp(revoked_at, "key_revoked_at"):
        raise ReceiptError("trust_key_revoked")
    if issued > current:
        raise ReceiptError("receipt_issued_in_future")

    if not isinstance(expected_binding, Mapping):
        raise ReceiptError("expected_binding_invalid")
    required = (
        "tenant_id", "evidence_id", "evaluator_id",
        "evaluator_artifact_sha256", "evaluation_input_sha256",
        "evaluation_output_sha256", "scoring_configuration_sha256",
    )
    for field in required:
        if (field not in expected_binding
                or not isinstance(expected_binding[field], str)
                or not hmac.compare_digest(
                    body[field].encode("utf-8"), expected_binding[field].encode("utf-8")
                )):
            raise ReceiptError(f"evidence_binding_mismatch:{field}")
    for field in ("source_sha256", "rule_definition_sha256"):
        if field in expected_binding and (
            not isinstance(expected_binding[field], (str, type(None)))
            or not hmac.compare_digest(
                (body.get(field) or "").encode("utf-8"),
                (expected_binding[field] or "").encode("utf-8"),
            )
        ):
            raise ReceiptError(f"evidence_binding_mismatch:{field}")

    public_key = Ed25519PublicKey.from_public_bytes(
        _decode_b64(key["public_key"], "trust_public_key", 32)
    )
    signature = _decode_b64(receipt["signature"], "receipt_signature", 64)
    try:
        public_key.verify(signature, DOMAIN + rfc8785.dumps(body))
    except InvalidSignature as exc:
        raise ReceiptError("receipt_signature_invalid") from exc

    if replay_store is not None:
        replay_store.consume(body["key_id"], body["nonce"])
    return {
        "status": "verified_signed_receipt",
        "signature_valid": True,
        "signer_trusted": True,
        "evidence_binding_valid": True,
        "execution_assurance": "signed_statement_only",
        "claim_truth_verified": False,
        "replay_protection": "persistent_local_ledger" if replay_store else "not_checked",
        "trust_bundle_id": trust_bundle.get("bundle_id"),
        "key_id": body["key_id"],
    }
