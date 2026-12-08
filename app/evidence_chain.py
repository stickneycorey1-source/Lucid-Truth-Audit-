from contextlib import closing
import hashlib
import hmac
import json
import os
import sqlite3
import uuid
from datetime import datetime, timezone
from typing import Any, Dict, List, Optional

from app.signed_receipts import verify_signed_receipt


class DuplicateEvidenceError(Exception):
    pass


class EvidenceChainStore:
    """Tenant-isolated, persistent, hash-chained evidence records."""

    def __init__(self, db_path: Optional[str] = None):
        self.db_path = db_path or os.getenv(
            "LUCID_LEDGER_DB_PATH", "lucid_audit_ledger.db"
        )
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        if self.db_path != ":memory:":
            parent = os.path.dirname(os.path.abspath(self.db_path))
            if parent:
                os.makedirs(parent, exist_ok=True)
        conn = sqlite3.connect(
            self.db_path, timeout=15.0, isolation_level=None
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA busy_timeout=15000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def _init_db(self) -> None:
        with closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS evidence_records (
                        id INTEGER PRIMARY KEY AUTOINCREMENT,
                        evidence_id TEXT NOT NULL,
                        tenant_id TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        payload_json TEXT NOT NULL,
                        prev_hash TEXT NOT NULL,
                        entry_hash TEXT NOT NULL,
                        UNIQUE(tenant_id, evidence_id)
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE INDEX IF NOT EXISTS idx_evidence_tenant
                    ON evidence_records(tenant_id, id DESC)
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS evaluator_receipt_nonces (
                        tenant_id TEXT NOT NULL,
                        key_id TEXT NOT NULL,
                        nonce TEXT NOT NULL,
                        evidence_id TEXT NOT NULL,
                        accepted_at TEXT NOT NULL,
                        PRIMARY KEY (tenant_id, key_id, nonce)
                    )
                    """
                )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    @staticmethod
    def _canonical_json(value: Dict[str, Any]) -> str:
        return json.dumps(
            value,
            sort_keys=True,
            ensure_ascii=False,
            allow_nan=False,
            separators=(",", ":"),
        )

    @classmethod
    def _hash_record(
        cls,
        evidence_id: str,
        tenant_id: str,
        created_at: str,
        payload_json: str,
        prev_hash: str,
    ) -> str:
        envelope = {
            "schema_version": 1,
            "evidence_id": evidence_id,
            "tenant_id": tenant_id,
            "created_at": created_at,
            "payload_json": payload_json,
            "prev_hash": prev_hash,
        }
        encoded = cls._canonical_json(envelope).encode("utf-8")
        return hashlib.sha256(encoded).hexdigest()

    def add(
        self,
        tenant_id: str,
        payload: Dict[str, Any],
        evidence_id: Optional[str] = None,
    ) -> Dict[str, Any]:
        if not tenant_id or not tenant_id.strip():
            raise ValueError("tenant_id must be a non-empty string")
        normalized_payload = dict(payload)
        signed_execution_receipt = normalized_payload.pop("signed_execution_receipt", None)
        receipt_body = signed_execution_receipt.get("body") if isinstance(signed_execution_receipt, dict) else None
        receipt_evidence_id = receipt_body.get("evidence_id") if isinstance(receipt_body, dict) else None
        if receipt_evidence_id is not None and not isinstance(receipt_evidence_id, str):
            raise ValueError("signed receipt evidence_id must be a string")
        resolved_evidence_id = (evidence_id or receipt_evidence_id or "").strip() or str(uuid.uuid4())
        created_at = datetime.now(timezone.utc).isoformat()
        normalized_payload.pop("conclusion_origin", None)
        normalized_payload.pop("conclusion_schema_version", None)

        # Never trust a caller-supplied manifest. Bind a server-generated
        # declaration of the source metadata into the record hash. This
        # attests only that LTA recorded the caller's URI and digest; it does
        # not fetch, authenticate, or independently verify the source bytes.
        normalized_payload.pop("source_manifest", None)
        source_uri = normalized_payload.get("source_uri")
        source_sha256 = normalized_payload.get("source_sha256")
        if source_uri is not None or source_sha256 is not None:
            if not isinstance(source_uri, str) or not source_uri.strip():
                raise ValueError("source_uri must be a non-empty string when source_sha256 is supplied")
            if (
                not isinstance(source_sha256, str)
                or len(source_sha256) != 64
                or any(ch not in "0123456789abcdefABCDEF" for ch in source_sha256)
            ):
                raise ValueError("source_sha256 must be a 64-character hexadecimal digest")
            normalized_payload["source_manifest"] = {
                "schema_version": 1,
                "source_uri": source_uri,
                "source_sha256": source_sha256.lower(),
                "captured_at": created_at,
                "attestation_method": "caller_asserted",
            }

        # Evaluator reproducibility metadata is caller-asserted. LTA computes
        # canonical digests and binds them to the record, but does not prove
        # that the declared evaluator artifact executed.
        normalized_payload.pop("evaluation_manifest", None)
        evaluation_fields = (
            "evaluator_artifact_sha256",
            "evaluation_input",
            "evaluation_output",
            "scoring_configuration",
        )
        evaluation_present = any(
            normalized_payload.get(field) is not None
            for field in evaluation_fields
        )
        if evaluation_present:
            evaluator_id = normalized_payload.get("evaluator_id")
            evaluator_version = normalized_payload.get("evaluator_version")
            artifact_sha256 = normalized_payload.get("evaluator_artifact_sha256")
            evaluation_input = normalized_payload.get("evaluation_input")
            evaluation_output = normalized_payload.get("evaluation_output")
            scoring_configuration = normalized_payload.get("scoring_configuration")
            if not isinstance(evaluator_id, str) or not evaluator_id.strip():
                raise ValueError("evaluator_id is required for evaluation provenance")
            if not isinstance(evaluator_version, str) or not evaluator_version.strip():
                raise ValueError("evaluator_version is required for evaluation provenance")
            if (
                not isinstance(artifact_sha256, str)
                or len(artifact_sha256) != 64
                or any(ch not in "0123456789abcdefABCDEF" for ch in artifact_sha256)
            ):
                raise ValueError("evaluator_artifact_sha256 must be a 64-character hexadecimal digest")
            if not isinstance(evaluation_input, dict):
                raise ValueError("evaluation_input must be an object")
            if not isinstance(evaluation_output, dict):
                raise ValueError("evaluation_output must be an object")
            if not isinstance(scoring_configuration, dict):
                raise ValueError("scoring_configuration must be an object")
            input_json = self._canonical_json(evaluation_input)
            output_json = self._canonical_json(evaluation_output)
            scoring_json = self._canonical_json(scoring_configuration)
            normalized_payload["evaluation_manifest"] = {
                "schema_version": 1,
                "evaluator_id": evaluator_id,
                "evaluator_version": evaluator_version,
                "evaluator_artifact_sha256": artifact_sha256.lower(),
                "evaluation_input_sha256": hashlib.sha256(input_json.encode("utf-8")).hexdigest(),
                "evaluation_output_sha256": hashlib.sha256(output_json.encode("utf-8")).hexdigest(),
                "scoring_configuration_sha256": hashlib.sha256(scoring_json.encode("utf-8")).hexdigest(),
                "execution_recorded_at": created_at,
                "attestation_method": "caller_asserted",
            }

        # Derive the fingerprint from the exact canonical rule definition.
        # A caller-supplied digest is never trusted; both the definition and
        # computed digest are included in the payload bound by entry_hash.
        normalized_payload.pop("rule_definition_sha256", None)
        rule_definition = normalized_payload.get("rule_definition")
        if rule_definition is not None:
            if not isinstance(rule_definition, dict):
                raise ValueError("rule_definition must be an object")
            rule_definition_json = self._canonical_json(rule_definition)
            normalized_payload["rule_definition_sha256"] = hashlib.sha256(
                rule_definition_json.encode("utf-8")
            ).hexdigest()

        conclusion = normalized_payload.get("conclusion")
        if conclusion is None:
            tests = normalized_payload.get("test_results") or []
            counterexamples = normalized_payload.get("counterexamples") or []
            unresolved = any(
                isinstance(item, dict) and item.get("resolved") is not True
                for item in counterexamples
            )
            if unresolved:
                derived = {
                    "status": "inconclusive",
                    "rationale": "At least one submitted counterexample remains unresolved.",
                    "confidence_score": None,
                    "confidence_method": None,
                }
            elif tests and all(
                isinstance(item, dict) and item.get("passed") is True
                for item in tests
            ):
                derived = {
                    "status": "supported",
                    "rationale": "All submitted tests passed; this is a recorded assessment, not independent proof of claim truth.",
                    "confidence_score": None,
                    "confidence_method": None,
                }
            elif tests and any(
                isinstance(item, dict) and item.get("passed") is False
                for item in tests
            ):
                derived = {
                    "status": "refuted",
                    "rationale": "At least one submitted test failed; this is a recorded assessment, not independent proof of claim truth.",
                    "confidence_score": None,
                    "confidence_method": None,
                }
            else:
                derived = {
                    "status": "inconclusive",
                    "rationale": "No sufficient test results were supplied to derive a conclusion.",
                    "confidence_score": None,
                    "confidence_method": None,
                }
            normalized_payload["conclusion"] = derived
            normalized_payload["conclusion_origin"] = "derived"
        else:
            normalized_payload["conclusion_origin"] = "submitted"
        normalized_payload["conclusion_schema_version"] = 1

        if signed_execution_receipt is not None:
            trust_bundle_raw = os.getenv("LTA_EVALUATOR_TRUST_BUNDLE_JSON", "")
            if not trust_bundle_raw:
                raise ValueError("signed_execution_receipt requires LTA_EVALUATOR_TRUST_BUNDLE_JSON")
            try:
                trust_bundle = json.loads(trust_bundle_raw)
            except json.JSONDecodeError as exc:
                raise ValueError("LTA_EVALUATOR_TRUST_BUNDLE_JSON must contain valid JSON") from exc
            receipt_result = verify_signed_receipt(
                signed_execution_receipt,
                trust_bundle,
                tenant_id=tenant_id,
                evidence_id=resolved_evidence_id,
                payload=normalized_payload,
            )
            if receipt_result.get("status") != "verified_signed_receipt":
                raise ValueError(
                    "signed_execution_receipt rejected: "
                    + str(receipt_result.get("reason_code", "verification_failed"))
                )
            normalized_payload["signed_execution_receipt"] = signed_execution_receipt
            normalized_payload["signed_execution_receipt_verification"] = receipt_result

        payload_json = self._canonical_json(normalized_payload)

        # BEGIN IMMEDIATE serializes competing writers before reading
        # the previous tenant hash and inserting the next record.
        with closing(self._connect()) as conn:
            try:
                conn.execute("BEGIN IMMEDIATE")
                if signed_execution_receipt is not None:
                    receipt_body = signed_execution_receipt["body"]
                    try:
                        conn.execute(
                            """
                            INSERT INTO evaluator_receipt_nonces
                                (tenant_id, key_id, nonce, evidence_id, accepted_at)
                            VALUES (?, ?, ?, ?, ?)
                            """,
                            (
                                tenant_id,
                                receipt_body["key_id"],
                                receipt_body["nonce"],
                                resolved_evidence_id,
                                created_at,
                            ),
                        )
                    except sqlite3.IntegrityError as exc:
                        raise ValueError("signed evaluator receipt nonce has already been used for this tenant and key") from exc
                    normalized_payload["signed_execution_receipt_verification"]["nonce_replay_checked"] = True
                    normalized_payload["signed_execution_receipt_verification"]["nonce_replay_scope"] = "local_evidence_store"
                    payload_json = self._canonical_json(normalized_payload)
                previous = conn.execute(
                    """
                    SELECT entry_hash FROM evidence_records
                    WHERE tenant_id = ?
                    ORDER BY id DESC LIMIT 1
                    """,
                    (tenant_id,),
                ).fetchone()
                prev_hash = previous["entry_hash"] if previous else "GENESIS"
                entry_hash = self._hash_record(
                    resolved_evidence_id,
                    tenant_id,
                    created_at,
                    payload_json,
                    prev_hash,
                )
                cur = conn.execute(
                    """
                    INSERT INTO evidence_records (
                        evidence_id, tenant_id, created_at,
                        payload_json, prev_hash, entry_hash
                    ) VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        resolved_evidence_id,
                        tenant_id,
                        created_at,
                        payload_json,
                        prev_hash,
                        entry_hash,
                    ),
                )
                conn.execute("COMMIT")
            except ValueError:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
            except sqlite3.IntegrityError as exc:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise DuplicateEvidenceError(str(exc)) from exc
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

        return {
            "record_number": cur.lastrowid,
            "evidence_id": resolved_evidence_id,
            "tenant_id": tenant_id,
            "created_at": created_at,
            "payload": normalized_payload,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }

    def list_records(
        self, tenant_id: str, limit: int = 100
    ) -> List[Dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id, evidence_id, tenant_id, created_at,
                       payload_json, prev_hash, entry_hash
                FROM evidence_records
                WHERE tenant_id = ?
                ORDER BY id DESC LIMIT ?
                """,
                (tenant_id, limit),
            ).fetchall()

        return [
            {
                "record_number": row["id"],
                "evidence_id": row["evidence_id"],
                "tenant_id": row["tenant_id"],
                "created_at": row["created_at"],
                "payload": json.loads(row["payload_json"]),
                "prev_hash": row["prev_hash"],
                "entry_hash": row["entry_hash"],
            }
            for row in rows
        ]

    @staticmethod
    def _source_manifest_error(payload: Dict[str, Any], created_at: str) -> Optional[str]:
        """Check a manifest's internal consistency without claiming source authenticity.

        Absence is accepted for legacy records. New manifests bind the source
        metadata asserted by the caller and the record timestamp.
        """
        manifest = payload.get("source_manifest")
        if manifest is None:
            return None
        if not isinstance(manifest, dict):
            return "Source manifest must be an object."
        if manifest.get("schema_version") != 1:
            return "Unsupported source manifest schema version."
        if manifest.get("source_uri") != payload.get("source_uri"):
            return "Source manifest URI does not match the recorded source URI."
        digest = payload.get("source_sha256")
        if (
            not isinstance(digest, str)
            or len(digest) != 64
            or any(ch not in "0123456789abcdefABCDEF" for ch in digest)
            or manifest.get("source_sha256") != digest.lower()
        ):
            return "Source manifest digest does not match the recorded source digest."
        if manifest.get("captured_at") != created_at:
            return "Source manifest timestamp does not match the record timestamp."
        if manifest.get("attestation_method") != "caller_asserted":
            return "Unsupported source attestation method."
        return None

    @classmethod
    def _evaluation_manifest_error(
        cls, payload: Dict[str, Any], created_at: str
    ) -> Optional[str]:
        """Validate caller-asserted evaluator digests and their bound payloads."""
        manifest = payload.get("evaluation_manifest")
        if manifest is None:
            return None
        if not isinstance(manifest, dict):
            return "Evaluation manifest must be an object."
        if manifest.get("schema_version") != 1:
            return "Unsupported evaluation manifest schema version."
        if manifest.get("evaluator_id") != payload.get("evaluator_id"):
            return "Evaluation manifest evaluator ID does not match the payload."
        if manifest.get("evaluator_version") != payload.get("evaluator_version"):
            return "Evaluation manifest evaluator version does not match the payload."

        artifact_digest = payload.get("evaluator_artifact_sha256")
        if (
            not isinstance(artifact_digest, str)
            or len(artifact_digest) != 64
            or any(ch not in "0123456789abcdefABCDEF" for ch in artifact_digest)
            or manifest.get("evaluator_artifact_sha256") != artifact_digest.lower()
        ):
            return "Evaluation manifest artifact digest does not match the payload."

        for field, digest_field, label in (
            ("evaluation_input", "evaluation_input_sha256", "input"),
            ("evaluation_output", "evaluation_output_sha256", "output"),
            ("scoring_configuration", "scoring_configuration_sha256", "scoring configuration"),
        ):
            value = payload.get(field)
            if not isinstance(value, dict):
                return f"Evaluation manifest {label} must be an object."
            try:
                canonical = cls._canonical_json(value)
            except (TypeError, ValueError):
                return f"Evaluation manifest {label} is not canonicalizable."
            actual = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
            expected = manifest.get(digest_field)
            if not isinstance(expected, str) or not hmac.compare_digest(actual, expected):
                return f"Evaluation manifest {label} digest mismatch."

        if manifest.get("execution_recorded_at") != created_at:
            return "Evaluation manifest timestamp does not match the record timestamp."
        if manifest.get("attestation_method") != "caller_asserted":
            return "Unsupported evaluator attestation method."
        return None

    @classmethod
    def verify_records(
        cls,
        records: List[Dict[str, Any]],
        *,
        expected_head_hash: Optional[str] = None,
        expected_record_count: Optional[int] = None,
        trust_bundle: Optional[Dict[str, Any]] = None,
    ) -> Dict[str, Any]:
        """Verify exported evidence records without opening the source database.

        Records may contain the stored canonical payload_json string or the
        public API's decoded payload object. Optional anchors detect incomplete
        exports as well as altered records.
        """
        supplied = list(records)
        if expected_record_count is not None and len(supplied) != expected_record_count:
            return {
                "chain_valid": False,
                "checked_records": len(supplied),
                "broken_at_record": None,
                "error": "Export record count does not match the expected anchor.",
                "head_hash": None,
            }

        def _record_number(item: Dict[str, Any]) -> int:
            if not isinstance(item, dict):
                return 0
            value = item.get("record_number", item.get("id", 0))
            try:
                return int(value)
            except (TypeError, ValueError):
                return 0

        ordered = sorted(supplied, key=_record_number)
        expected_prev = "GENESIS"
        seen_ids = set()
        tenant = None
        head_hash = None
        signed_receipt_results = []

        for item in ordered:
            if not isinstance(item, dict):
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": None,
                    "error": "Each exported evidence record must be an object.",
                    "head_hash": head_hash,
                }
            record_number = item.get("record_number", item.get("id"))
            try:
                evidence_id = str(item["evidence_id"])
                tenant_id = str(item["tenant_id"])
                created_at = str(item["created_at"])
                prev_hash = str(item["prev_hash"])
                entry_hash = str(item["entry_hash"])
                if "payload_json" in item:
                    payload_json = item["payload_json"]
                    if not isinstance(payload_json, str):
                        raise ValueError("payload_json must be a string")
                    parsed_payload = json.loads(payload_json)
                    if not isinstance(parsed_payload, dict):
                        raise ValueError("payload_json must encode an object")
                else:
                    if not isinstance(item["payload"], dict):
                        raise ValueError("payload must be an object")
                    parsed_payload = item["payload"]
                    payload_json = cls._canonical_json(parsed_payload)
            except (KeyError, TypeError, ValueError) as exc:
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": record_number,
                    "error": f"Malformed evidence record: {exc}",
                    "head_hash": head_hash,
                }

            manifest_error = cls._source_manifest_error(parsed_payload, created_at)
            if manifest_error is not None:
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": record_number,
                    "error": manifest_error,
                    "head_hash": head_hash,
                }
            evaluation_error = cls._evaluation_manifest_error(parsed_payload, created_at)
            if evaluation_error is not None:
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": record_number,
                    "error": evaluation_error,
                    "head_hash": head_hash,
                }

            signed_receipt = parsed_payload.get("signed_execution_receipt")
            if signed_receipt is not None:
                if trust_bundle is None:
                    receipt_result = {
                        "status": "unverified_missing_trust",
                        "reason_code": "trust_bundle_not_supplied",
                        "signature_valid": False,
                        "signer_trusted": False,
                        "evidence_binding_valid": False,
                        "claim_truth_verified": False,
                    }
                else:
                    receipt_result = verify_signed_receipt(
                        signed_receipt, trust_bundle, tenant_id=tenant_id,
                        evidence_id=evidence_id, payload=parsed_payload,
                    )
                signed_receipt_results.append({
                    "evidence_id": evidence_id,
                    **receipt_result,
                })
            elif parsed_payload.get("evaluation_manifest") is not None:
                signed_receipt_results.append({
                    "evidence_id": evidence_id,
                    "status": "caller_asserted_only",
                    "reason_code": "no_signed_receipt",
                    "signature_valid": False,
                    "signer_trusted": False,
                    "evidence_binding_valid": False,
                    "claim_truth_verified": False,
                })

            if tenant is None:
                tenant = tenant_id
            elif tenant_id != tenant:
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": record_number,
                    "error": "An export must contain records for exactly one tenant.",
                    "head_hash": head_hash,
                }

            if evidence_id in seen_ids:
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": record_number,
                    "error": "Duplicate evidence_id in export.",
                    "head_hash": head_hash,
                }
            seen_ids.add(evidence_id)

            if not hmac.compare_digest(prev_hash, expected_prev):
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": record_number,
                    "error": "Broken previous-hash link.",
                    "head_hash": head_hash,
                }

            actual = cls._hash_record(
                evidence_id, tenant_id, created_at, payload_json, prev_hash
            )
            if not hmac.compare_digest(actual, entry_hash):
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": record_number,
                    "error": "Evidence entry hash mismatch.",
                    "head_hash": head_hash,
                }
            expected_prev = entry_hash
            head_hash = entry_hash

        if expected_head_hash is not None:
            if head_hash is None or not hmac.compare_digest(head_hash, expected_head_hash):
                return {
                    "chain_valid": False,
                    "checked_records": len(ordered),
                    "broken_at_record": None,
                    "error": "Export head hash does not match the expected anchor.",
                    "head_hash": head_hash,
                }

        return {
            "chain_valid": True,
            "checked_records": len(ordered),
            "broken_at_record": None,
            "error": None,
            "head_hash": head_hash,
            "signed_receipts": signed_receipt_results,
            "claim_truth_verified": False,
        }

    def verify(self, tenant_id: str) -> Dict[str, Any]:
        with closing(self._connect()) as conn:
            rows = conn.execute(
                """
                SELECT id AS record_number, evidence_id, tenant_id, created_at,
                       payload_json, prev_hash, entry_hash
                FROM evidence_records
                WHERE tenant_id = ?
                ORDER BY id ASC
                """,
                (tenant_id,),
            ).fetchall()

        result = self.verify_records([dict(row) for row in rows])
        # Preserve the established verify() response contract for callers.
        return {
            "chain_valid": result["chain_valid"],
            "checked_records": result["checked_records"],
            "broken_at_record": result["broken_at_record"],
        }