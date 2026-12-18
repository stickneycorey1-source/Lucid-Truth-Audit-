"""Verification of externally signed evaluator execution receipts.

This module verifies attribution to an enrolled Ed25519 key. It does not prove
that an artifact actually executed, that the host was uncompromised, or that an
evaluation claim is true.

Trust-bundle provisioning, trusted timestamping, and cross-host replay
coordination are deliberately outside this module's assurance boundary.
"""
from __future__ import annotations

import base64
import binascii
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
DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
BASE64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")
BODY_FIELDS = {
    "schema_version", "algorithm", "issuer", "key_id", "evaluator_id",
    "evaluator_artifact_sha256", "evaluation_input_sha256",
    "evaluation_output_sha256", "scoring_configuration_sha256",
    "tenant_id", "evidence_id", "source_sha256", "rule_definition_sha256",
    "run_id", "issued_at", "nonce", "workload_identity",
}
RECEIPT_FIELDS = {"body", "signature"}
TRUST_BUNDLE_FIELDS = {"schema_version", "bundle_id", "keys"}
KEY_FIELDS = {
    "key_id", "public_key", "issuer", "evaluator_id", "tenant_ids",
    "not_before", "not_after", "revoked_at",
}

# Limits apply to both serialized input and in-memory mappings. Serialized
# entry points enforce MAX_INPUT_BYTES before JSON parsing.
MAX_INPUT_BYTES = 64 * 1024
MAX_CANONICAL_BODY_BYTES = 48 * 1024
MAX_TRUST_BUNDLE_BYTES = 64 * 1024
MAX_NESTING_DEPTH = 16
MAX_JSON_NODES = 4096
MAX_STRING_BYTES = 8192
MAX_TRUST_KEYS = 256


class ReceiptError(ValueError):
    """A supplied receipt is malformed, untrusted, or cryptographically invalid."""


@dataclass(frozen=True)
class ReplayStore:
    """Persistent SQLite nonce ledger; uniqueness is enforced transactionally."""

    path: str

    def consume(self, key_id: str, nonce: str) -> None:
        if not isinstance(self.path, str) or not self.path.strip() or self.path == ":memory:":
            raise ReceiptError("replay_store_must_be_persistent")
        db_path = Path(self.path)
        if db_path.name in ("", ".", ".."):
            raise ReceiptError("replay_store_path_invalid")
        try:
            db_path.parent.mkdir(parents=True, exist_ok=True)
            with sqlite3.connect(str(db_path), timeout=15) as conn:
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
        except ReceiptError:
            raise
        except (OSError, sqlite3.Error) as exc:
            raise ReceiptError("replay_store_unavailable") from exc


def _timestamp(value: Any, field: str) -> datetime:
    if not isinstance(value, str) or not TIMESTAMP_RE.fullmatch(value):
        raise ReceiptError(f"{field}_invalid")
    try:
        # Accept RFC 3339 UTC Z or an explicit numeric offset. Naive values
        # and sub-microsecond precision are rejected to avoid truncation.
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith("Z") else value)
    except ValueError as exc:
        raise ReceiptError(f"{field}_invalid") from exc
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        raise ReceiptError(f"{field}_must_include_timezone")
    return parsed.astimezone(timezone.utc)


def _reject_duplicate_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ReceiptError("json_duplicate_key")
        result[key] = value
    return result


def _reject_json_constant(value: str) -> None:
    raise ReceiptError("json_nonstandard_constant")


def _parse_json_bytes(raw: bytes, field: str, limit: int) -> Any:
    if not isinstance(raw, bytes) or not raw:
        raise ReceiptError(f"{field}_empty_or_invalid")
    if len(raw) > limit:
        raise ReceiptError(f"{field}_too_large")
    if raw.startswith(b"\xef\xbb\xbf"):
        raise ReceiptError(f"{field}_bom_not_allowed")
    try:
        text = raw.decode("utf-8", errors="strict")
        return json.loads(
            text,
            object_pairs_hook=_reject_duplicate_pairs,
            parse_constant=_reject_json_constant,
        )
    except ReceiptError:
        raise
    except (UnicodeDecodeError, json.JSONDecodeError, RecursionError, ValueError) as exc:
        raise ReceiptError(f"{field}_json_invalid") from exc


def _check_bounded_json(value: Any, field: str) -> None:
    """Bound structure before canonicalization to limit CPU/memory amplification."""
    nodes = 0
    active: set[int] = set()

    def visit(item: Any, depth: int) -> None:
        nonlocal nodes
        nodes += 1
        if nodes > MAX_JSON_NODES:
            raise ReceiptError(f"{field}_too_many_nodes")
        if depth > MAX_NESTING_DEPTH:
            raise ReceiptError(f"{field}_nesting_too_deep")
        if item is None or isinstance(item, bool) or isinstance(item, int):
            return
        if isinstance(item, float):
            # RFC 8785 handles finite IEEE-754 values only.
            if item != item or item in (float("inf"), float("-inf")):
                raise ReceiptError(f"{field}_number_invalid")
            return
        if isinstance(item, str):
            try:
                size = len(item.encode("utf-8"))
            except UnicodeEncodeError as exc:
                raise ReceiptError(f"{field}_string_invalid") from exc
            if size > MAX_STRING_BYTES:
                raise ReceiptError(f"{field}_string_too_large")
            return
        if isinstance(item, dict):
            identity = id(item)
            if identity in active:
                raise ReceiptError(f"{field}_cyclic_structure")
            active.add(identity)
            try:
                for key, child in item.items():
                    if not isinstance(key, str):
                        raise ReceiptError(f"{field}_object_key_invalid")
                    visit(key, depth + 1)
                    visit(child, depth + 1)
            finally:
                active.remove(identity)
            return
        if isinstance(item, list):
            identity = id(item)
            if identity in active:
                raise ReceiptError(f"{field}_cyclic_structure")
            active.add(identity)
            try:
                for child in item:
                    visit(child, depth + 1)
            finally:
                active.remove(identity)
            return
        raise ReceiptError(f"{field}_value_not_json_compatible")

    visit(value, 0)


def _canonical_body(body: Any) -> bytes:
    _check_bounded_json(body, "receipt_body")
    try:
        canonical = rfc8785.dumps(body)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ReceiptError("receipt_body_not_jcs_compatible") from exc
    if len(canonical) > MAX_CANONICAL_BODY_BYTES:
        raise ReceiptError("receipt_body_too_large")
    return canonical


def _decode_b64(value: Any, field: str, expected_length: int) -> bytes:
    if not isinstance(value, str) or not value or not BASE64URL_RE.fullmatch(value):
        raise ReceiptError(f"{field}_invalid")
    try:
        raw = base64.b64decode(
            value + "=" * (-len(value) % 4),
            altchars=b"-_",
            validate=True,
        )
    except (ValueError, binascii.Error) as exc:
        raise ReceiptError(f"{field}_invalid") from exc
    if len(raw) != expected_length:
        raise ReceiptError(f"{field}_invalid_length")
    canonical = base64.urlsafe_b64encode(raw).decode("ascii").rstrip("=")
    if not hmac.compare_digest(canonical, value):
        raise ReceiptError(f"{field}_noncanonical")
    return raw


def _require_nonempty_string(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ReceiptError(f"{field}_invalid")
    return value


def _validate_body(body: Any) -> bytes:
    if not isinstance(body, dict) or set(body) != BODY_FIELDS:
        raise ReceiptError("receipt_body_schema_invalid")
    if type(body["schema_version"]) is not int or body["schema_version"] != 1:
        raise ReceiptError("receipt_schema_version_invalid")
    if body["algorithm"] != "Ed25519":
        raise ReceiptError("receipt_profile_unsupported")

    for field in (
        "issuer", "key_id", "evaluator_id", "tenant_id", "evidence_id", "run_id"
    ):
        _require_nonempty_string(body[field], field)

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

    nonce = body["nonce"]
    try:
        parsed_nonce = uuid.UUID(nonce) if isinstance(nonce, str) else None
    except (ValueError, TypeError, AttributeError) as exc:
        raise ReceiptError("nonce_invalid") from exc
    if parsed_nonce is None or parsed_nonce.version != 4 or str(parsed_nonce) != nonce:
        raise ReceiptError("nonce_must_be_canonical_uuid4")

    _timestamp(body["issued_at"], "issued_at")
    if body["workload_identity"] is not None and not isinstance(
        body["workload_identity"], dict
    ):
        raise ReceiptError("workload_identity_invalid")
    return _canonical_body(body)


def _validate_trust_bundle(trust_bundle: Any) -> tuple[dict[str, Any], bytes]:
    if not isinstance(trust_bundle, Mapping):
        raise ReceiptError("trust_bundle_invalid")
    bundle = dict(trust_bundle)
    if set(bundle) != TRUST_BUNDLE_FIELDS:
        raise ReceiptError("trust_bundle_schema_invalid")
    if type(bundle["schema_version"]) is not int or bundle["schema_version"] != 1:
        raise ReceiptError("trust_bundle_schema_version_invalid")
    _require_nonempty_string(bundle["bundle_id"], "trust_bundle_id")
    keys = bundle["keys"]
    if not isinstance(keys, list) or not keys or len(keys) > MAX_TRUST_KEYS:
        raise ReceiptError("trust_bundle_keys_invalid")
    _check_bounded_json(bundle, "trust_bundle")
    try:
        canonical = rfc8785.dumps(bundle)
    except (TypeError, ValueError, OverflowError) as exc:
        raise ReceiptError("trust_bundle_not_jcs_compatible") from exc
    if len(canonical) > MAX_TRUST_BUNDLE_BYTES:
        raise ReceiptError("trust_bundle_too_large")
    return bundle, canonical


def validate_trust_bundle(trust_bundle: Any) -> dict[str, Any]:
    """Validate a server-provisioned trust bundle before accepting submissions."""
    bundle, _ = _validate_trust_bundle(trust_bundle)
    for key in bundle["keys"]:
        _validate_key(key)
    key_ids = [key["key_id"] for key in bundle["keys"]]
    if len(set(key_ids)) != len(key_ids):
        raise ReceiptError("trust_key_id_duplicate")
    return bundle


def _validate_key(key: Any) -> dict[str, Any]:
    if not isinstance(key, dict) or set(key) != KEY_FIELDS:
        raise ReceiptError("trust_key_schema_invalid")
    for field in ("key_id", "issuer", "evaluator_id"):
        _require_nonempty_string(key[field], f"trust_{field}")
    if not isinstance(key["tenant_ids"], list) or not key["tenant_ids"]:
        raise ReceiptError("trust_key_tenant_scope_invalid")
    if any(not isinstance(value, str) or not value.strip() for value in key["tenant_ids"]):
        raise ReceiptError("trust_key_tenant_scope_invalid")
    if len(set(key["tenant_ids"])) != len(key["tenant_ids"]):
        raise ReceiptError("trust_key_tenant_scope_duplicate")
    _decode_b64(key["public_key"], "trust_public_key", 32)
    not_before = _timestamp(key["not_before"], "key_not_before")
    not_after = _timestamp(key["not_after"], "key_not_after")
    if not_before > not_after:
        raise ReceiptError("trust_key_validity_interval_invalid")
    if key["revoked_at"] is not None:
        _timestamp(key["revoked_at"], "key_revoked_at")
    return key


def _binding_matches(body_value: Any, expected_value: Any, field: str) -> None:
    if not isinstance(body_value, str) or not isinstance(expected_value, str):
        raise ReceiptError(f"evidence_binding_invalid:{field}")
    try:
        matches = hmac.compare_digest(
            body_value.encode("utf-8", errors="strict"),
            expected_value.encode("utf-8", errors="strict"),
        )
    except UnicodeEncodeError as exc:
        raise ReceiptError(f"evidence_binding_invalid:{field}") from exc
    if not matches:
        raise ReceiptError(f"evidence_binding_mismatch:{field}")


def verify_receipt(
    receipt: Mapping[str, Any],
    trust_bundle: Mapping[str, Any],
    *,
    expected_binding: Mapping[str, Any],
    now: Optional[datetime] = None,
    replay_store: Optional[ReplayStore] = None,
) -> dict[str, Any]:
    """Verify a signed receipt against an independently provisioned trust bundle.

    The key is checked for validity at issuance. A key that is currently revoked
    is rejected for every receipt. A receipt dated at or after its revocation
    time is also rejected. Historical acceptance after key expiry is allowed,
    but this module does not independently timestamp the receipt: issued_at is
    a signer assertion, not trusted chronology.

    Replay protection is local to the supplied persistent SQLite database. It
    is not shared across hosts or independent offline verifier installations.
    """
    if not isinstance(receipt, Mapping) or set(receipt) != RECEIPT_FIELDS:
        raise ReceiptError("receipt_schema_invalid")
    body = receipt["body"]
    canonical_body = _validate_body(body)

    bundle, _ = _validate_trust_bundle(trust_bundle)
    matches = [
        item for item in bundle["keys"]
        if isinstance(item, dict) and item.get("key_id") == body["key_id"]
    ]
    if len(matches) != 1:
        raise ReceiptError("trust_key_missing_or_ambiguous")
    key = _validate_key(matches[0])

    if (
        key["evaluator_id"] != body["evaluator_id"]
        or key["key_id"] != body["key_id"]
        or key["issuer"] != body["issuer"]
    ):
        raise ReceiptError("trust_identity_mismatch")
    if body["tenant_id"] not in key["tenant_ids"]:
        raise ReceiptError("trust_scope_denied")

    issued = _timestamp(body["issued_at"], "issued_at")
    if now is None:
        current = datetime.now(timezone.utc)
    else:
        if not isinstance(now, datetime) or now.tzinfo is None or now.utcoffset() is None:
            raise ReceiptError("verification_time_must_include_timezone")
        current = now.astimezone(timezone.utc)

    not_before = _timestamp(key["not_before"], "key_not_before")
    not_after = _timestamp(key["not_after"], "key_not_after")
    if issued < not_before or issued > not_after:
        raise ReceiptError("trust_key_outside_validity")

    revoked_at = (
        _timestamp(key["revoked_at"], "key_revoked_at")
        if key["revoked_at"] is not None else None
    )
    if revoked_at is not None and (current >= revoked_at or issued >= revoked_at):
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
        if field not in expected_binding:
            raise ReceiptError(f"evidence_binding_missing:{field}")
        _binding_matches(body[field], expected_binding[field], field)

    for field in ("source_sha256", "rule_definition_sha256"):
        if field in expected_binding:
            expected = expected_binding[field]
            actual = body[field]
            if expected is None and actual is None:
                continue
            _binding_matches(actual, expected, field)

    public_key_bytes = _decode_b64(key["public_key"], "trust_public_key", 32)
    signature = _decode_b64(receipt["signature"], "receipt_signature", 64)
    try:
        Ed25519PublicKey.from_public_bytes(public_key_bytes).verify(
            signature, DOMAIN + canonical_body
        )
    except (InvalidSignature, ValueError) as exc:
        raise ReceiptError("receipt_signature_invalid") from exc

    if replay_store is not None:
        if not isinstance(replay_store, ReplayStore):
            raise ReceiptError("replay_store_invalid")
        replay_store.consume(body["key_id"], body["nonce"])

    return {
        "status": "verified_signed_receipt",
        "signature_valid": True,
        "signer_trusted": True,
        "evidence_binding_valid": True,
        "execution_assurance": "signed_statement_only",
        "claim_truth_verified": False,
        "replay_protection": (
            "persistent_local_ledger" if replay_store is not None else "not_checked"
        ),
        "trust_bundle_id": bundle["bundle_id"],
        "key_id": body["key_id"],
    }


def verify_receipt_json(
    receipt_bytes: bytes,
    trust_bundle_bytes: bytes,
    *,
    expected_binding: Mapping[str, Any],
    now: Optional[datetime] = None,
    replay_store: Optional[ReplayStore] = None,
) -> dict[str, Any]:
    """Bounded serialized-input entry point; checks byte limits before JSON parsing."""
    receipt = _parse_json_bytes(receipt_bytes, "receipt", MAX_INPUT_BYTES)
    trust_bundle = _parse_json_bytes(
        trust_bundle_bytes, "trust_bundle", MAX_TRUST_BUNDLE_BYTES
    )
    if not isinstance(receipt, dict):
        raise ReceiptError("receipt_json_root_invalid")
    if not isinstance(trust_bundle, dict):
        raise ReceiptError("trust_bundle_json_root_invalid")
    return verify_receipt(
        receipt,
        trust_bundle,
        expected_binding=expected_binding,
        now=now,
        replay_store=replay_store,
    )
