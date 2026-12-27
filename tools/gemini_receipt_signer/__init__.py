"""Isolated signing core for Truvell-managed Gemini evaluation receipts.

This package deliberately contains no HTTP server, key generation, key storage,
or Gemini API client. Production deployments must inject a signing backend
implemented by an approved KMS/HSM or isolated signing service.
"""
from __future__ import annotations

import base64
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Protocol

import rfc8785

from app.signed_receipts import DOMAIN

DIGEST_RE = re.compile(r"^[0-9a-f]{64}$")
BODY_FIELDS = {
    "schema_version", "algorithm", "issuer", "key_id", "evaluator_id",
    "evaluator_artifact_sha256", "evaluation_input_sha256",
    "evaluation_output_sha256", "scoring_configuration_sha256",
    "tenant_id", "evidence_id", "source_sha256", "rule_definition_sha256",
    "run_id", "issued_at", "nonce", "workload_identity",
}
RECORD_FIELDS = {
    "evaluator_artifact_sha256", "evaluation_input_sha256",
    "evaluation_output_sha256", "scoring_configuration_sha256",
    "tenant_id", "evidence_id", "source_sha256", "rule_definition_sha256",
    "run_id", "workload_identity",
}


class SigningError(ValueError):
    """The evaluation record or signing backend is invalid."""


class Ed25519SigningBackend(Protocol):
    """Adapter contract; private key custody stays outside this package."""

    def sign(self, message: bytes) -> bytes:
        """Sign bytes using the configured Ed25519 key."""

    def public_key_bytes(self) -> bytes:
        """Return the matching raw 32-byte Ed25519 public key."""


@dataclass(frozen=True)
class GeminiReceiptIdentity:
    issuer: str
    key_id: str
    evaluator_id: str
    tenant_ids: tuple[str, ...]


class GeminiReceiptSigner:
    """Build a verifier-compatible receipt from an authenticated run record.

    The caller must obtain the record from its trusted orchestration path after
    receiving the Gemini response. This class does not call Gemini and cannot
    independently prove model execution, artifact loading, or claim truth.
    """

    def __init__(
        self,
        identity: GeminiReceiptIdentity,
        backend: Ed25519SigningBackend,
    ) -> None:
        if not isinstance(identity, GeminiReceiptIdentity):
            raise SigningError("signer_identity_invalid")
        for field in ("issuer", "key_id", "evaluator_id"):
            value = getattr(identity, field)
            if not isinstance(value, str) or not value.strip():
                raise SigningError(f"signer_{field}_invalid")
        if not identity.tenant_ids or any(
            not isinstance(item, str) or not item.strip()
            for item in identity.tenant_ids
        ):
            raise SigningError("signer_tenant_scope_invalid")
        if len(set(identity.tenant_ids)) != len(identity.tenant_ids):
            raise SigningError("signer_tenant_scope_duplicate")
        if not callable(getattr(backend, "sign", None)) or not callable(
            getattr(backend, "public_key_bytes", None)
        ):
            raise SigningError("signing_backend_invalid")
        self.identity = identity
        self.backend = backend

    @staticmethod
    def _timestamp(value: datetime) -> str:
        if not isinstance(value, datetime) or value.tzinfo is None or value.utcoffset() is None:
            raise SigningError("issued_at_must_include_timezone")
        return value.astimezone(timezone.utc).isoformat(timespec="microseconds").replace(
            "+00:00", "Z"
        )

    def _validate_record(self, record: Mapping[str, Any]) -> None:
        if not isinstance(record, Mapping) or set(record) != RECORD_FIELDS:
            raise SigningError("evaluation_record_schema_invalid")
        if record["tenant_id"] not in self.identity.tenant_ids:
            raise SigningError("signer_tenant_scope_denied")
        for field in (
            "evaluator_artifact_sha256", "evaluation_input_sha256",
            "evaluation_output_sha256", "scoring_configuration_sha256",
        ):
            if not isinstance(record[field], str) or not DIGEST_RE.fullmatch(record[field]):
                raise SigningError(f"{field}_invalid")
        for field in ("tenant_id", "evidence_id", "run_id"):
            if not isinstance(record[field], str) or not record[field].strip():
                raise SigningError(f"{field}_invalid")
        for field in ("source_sha256", "rule_definition_sha256"):
            value = record[field]
            if value is not None and (
                not isinstance(value, str) or not DIGEST_RE.fullmatch(value)
            ):
                raise SigningError(f"{field}_invalid")
        if record["workload_identity"] is not None and not isinstance(
            record["workload_identity"], dict
        ):
            raise SigningError("workload_identity_invalid")

    def sign_evaluation(
        self,
        record: Mapping[str, Any],
        *,
        issued_at: datetime | None = None,
        nonce: str | None = None,
    ) -> dict[str, Any]:
        """Return {body, signature} using the existing LTA v1 receipt profile."""
        self._validate_record(record)
        timestamp = self._timestamp(issued_at or datetime.now(timezone.utc))
        nonce_value = nonce or str(uuid.uuid4())
        try:
            parsed_nonce = uuid.UUID(nonce_value)
        except (ValueError, TypeError, AttributeError) as exc:
            raise SigningError("nonce_must_be_canonical_uuid4") from exc
        if parsed_nonce.version != 4 or str(parsed_nonce) != nonce_value:
            raise SigningError("nonce_must_be_canonical_uuid4")

        body = {
            "schema_version": 1,
            "algorithm": "Ed25519",
            "issuer": self.identity.issuer,
            "key_id": self.identity.key_id,
            "evaluator_id": self.identity.evaluator_id,
            **dict(record),
            "issued_at": timestamp,
            "nonce": nonce_value,
        }
        if set(body) != BODY_FIELDS:
            raise SigningError("receipt_body_schema_invalid")
        try:
            canonical_body = rfc8785.dumps(body)
        except (TypeError, ValueError, OverflowError) as exc:
            raise SigningError("receipt_body_not_canonicalizable") from exc
        signature = self.backend.sign(DOMAIN + canonical_body)
        if not isinstance(signature, bytes) or len(signature) != 64:
            raise SigningError("signing_backend_returned_invalid_signature")
        return {
            "body": body,
            "signature": base64.urlsafe_b64encode(signature).decode("ascii").rstrip("="),
        }

    def trust_bundle_entry(
        self,
        *,
        not_before: datetime,
        not_after: datetime,
    ) -> dict[str, Any]:
        """Return public metadata for an administrator-built trust bundle.

        This method exposes only the public key. It does not enroll or publish
        the key; a trust administrator must review and provision the result.
        """
        start = self._timestamp(not_before)
        end = self._timestamp(not_after)
        if not_before.astimezone(timezone.utc) > not_after.astimezone(timezone.utc):
            raise SigningError("trust_validity_interval_invalid")
        public_key = self.backend.public_key_bytes()
        if not isinstance(public_key, bytes) or len(public_key) != 32:
            raise SigningError("signing_backend_public_key_invalid")
        return {
            "key_id": self.identity.key_id,
            "public_key": base64.urlsafe_b64encode(public_key).decode("ascii").rstrip("="),
            "issuer": self.identity.issuer,
            "evaluator_id": self.identity.evaluator_id,
            "tenant_ids": list(self.identity.tenant_ids),
            "not_before": start,
            "not_after": end,
            "revoked_at": None,
        }
