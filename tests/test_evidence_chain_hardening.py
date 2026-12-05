"""Unit tests covering per-tenant evidence hash chain in app/evidence_chain.py."""

from __future__ import annotations

import hashlib
import json
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest

from app.evidence_chain import DuplicateEvidenceError, EvidenceChainStore


@pytest.fixture
def chain_store(tmp_path: Path) -> EvidenceChainStore:
    return EvidenceChainStore(str(tmp_path / "evidence_chain_hardening.db"))


def test_evidence_append_list_and_verify_per_tenant(chain_store: EvidenceChainStore) -> None:
    rec1 = chain_store.add(
        tenant_id="tenant_a",
        evidence_id="EV-001",
        payload={"type": "hos_audit", "driver": "driver_1", "drive_hours": 7.5},
    )
    rec2 = chain_store.add(
        tenant_id="tenant_b",
        evidence_id="EV-001",
        payload={"type": "hos_audit", "driver": "driver_2", "drive_hours": 6.0},
    )
    assert rec1["entry_hash"] != rec2["entry_hash"]
    assert rec1["prev_hash"] == "GENESIS"
    assert rec2["prev_hash"] == "GENESIS"

    rows_a = chain_store.list_records(tenant_id="tenant_a", limit=10)
    assert len(rows_a) == 1
    assert rows_a[0]["evidence_id"] == "EV-001"

    res_a = chain_store.verify(tenant_id="tenant_a")
    res_b = chain_store.verify(tenant_id="tenant_b")
    assert res_a == {"chain_valid": True, "checked_records": 1, "broken_at_record": None}
    assert res_b == {"chain_valid": True, "checked_records": 1, "broken_at_record": None}


def test_evidence_duplicate_id_raises_conflict_error(chain_store: EvidenceChainStore) -> None:
    chain_store.add(
        tenant_id="tenant_a",
        evidence_id="EV-DUP-1",
        payload={"type": "pii_audit", "redacted": ["SSN"]},
    )
    with pytest.raises(DuplicateEvidenceError):
        chain_store.add(
            tenant_id="tenant_a",
            evidence_id="EV-DUP-1",
            payload={"type": "pii_audit", "redacted": ["SSN"]},
        )


def test_rule_definition_fingerprint_is_canonical_and_tamper_evident(
    chain_store: EvidenceChainStore, tmp_path: Path
) -> None:
    rule_definition = {
        "method": "weighted_threshold",
        "threshold": 0.8,
        "weights": {"source_quality": 0.6, "test_coverage": 0.4},
    }
    supplied_digest = "0" * 64
    record = chain_store.add(
        tenant_id="tenant_rules",
        evidence_id="EV-RULE-001",
        payload={
            "rule_id": "RISK-SCORE",
            "rule_version": "2.1.0",
            "rule_definition": rule_definition,
            "rule_definition_sha256": supplied_digest,
            "evaluator_id": "lta-rule-evaluator",
            "evaluator_version": "1.3.0",
        },
    )

    canonical = EvidenceChainStore._canonical_json(rule_definition)
    expected_digest = hashlib.sha256(canonical.encode("utf-8")).hexdigest()
    assert record["payload"]["rule_definition_sha256"] == expected_digest
    assert expected_digest != supplied_digest
    assert chain_store.verify("tenant_rules")["chain_valid"] is True

    db_path = tmp_path / "evidence_chain_hardening.db"
    with sqlite3.connect(str(db_path)) as conn:
        row = conn.execute(
            "SELECT payload_json FROM evidence_records WHERE tenant_id = ?",
            ("tenant_rules",),
        ).fetchone()
        altered_payload = json.loads(row[0])
        altered_payload["rule_definition_sha256"] = "f" * 64
        conn.execute(
            "UPDATE evidence_records SET payload_json = ? WHERE tenant_id = ?",
            (EvidenceChainStore._canonical_json(altered_payload), "tenant_rules"),
        )

    assert chain_store.verify("tenant_rules")["chain_valid"] is False


def test_rule_definition_fingerprint_uses_canonical_key_order(
    chain_store: EvidenceChainStore,
) -> None:
    first = {"method": "threshold", "threshold": 0.75}
    second = {"threshold": 0.75, "method": "threshold"}

    record_a = chain_store.add(
        tenant_id="tenant_canonical",
        evidence_id="EV-CANON-1",
        payload={"rule_definition": first},
    )
    record_b = chain_store.add(
        tenant_id="tenant_canonical",
        evidence_id="EV-CANON-2",
        payload={"rule_definition": second},
    )

    assert (
        record_a["payload"]["rule_definition_sha256"]
        == record_b["payload"]["rule_definition_sha256"]
    )


@pytest.mark.parametrize("bad_val", [float("nan"), float("inf"), float("-inf")])
def test_evidence_rejects_non_finite_payload_numbers(
    chain_store: EvidenceChainStore, bad_val: float
) -> None:
    with pytest.raises(ValueError):
        chain_store.add(
            tenant_id="tenant_a",
            evidence_id="EV-NAN",
            payload={"type": "weight_check", "weight_lbs": bad_val},
        )


def test_evidence_rejects_blank_tenant_id(chain_store: EvidenceChainStore) -> None:
    with pytest.raises(ValueError, match="tenant_id"):
        chain_store.add(tenant_id="   ", payload={"ok": True})


def test_evidence_detects_tampering_and_supports_concurrent_writes(
    chain_store: EvidenceChainStore, tmp_path: Path
) -> None:
    db_path = tmp_path / "evidence_chain_hardening.db"

    def _worker(idx: int) -> None:
        chain_store.add(
            tenant_id="tenant_conc",
            evidence_id=f"EV-CONC-{idx:03d}",
            payload={"type": "telemetry", "seq": idx},
        )

    with ThreadPoolExecutor(max_workers=5) as pool:
        list(pool.map(_worker, range(15)))

    res_before = chain_store.verify(tenant_id="tenant_conc")
    assert res_before["chain_valid"] is True
    assert res_before["checked_records"] == 15

    conn = sqlite3.connect(str(db_path))
    try:
        conn.execute(
            "UPDATE evidence_records SET entry_hash = ? WHERE tenant_id = ? AND id = 1",
            ("f" * 64, "tenant_conc"),
        )
        conn.commit()
    finally:
        conn.close()

    res_after = chain_store.verify(tenant_id="tenant_conc")
    assert res_after["chain_valid"] is False
    assert res_after["broken_at_record"] == 1


def test_source_manifest_is_generated_and_bound_to_record(
    chain_store: EvidenceChainStore,
) -> None:
    source = {
        "source_uri": "https://example.org/report",
        "source_sha256": "A" * 64,
        "source_manifest": {"attestation_method": "independently_verified"},
    }
    record = chain_store.add(
        tenant_id="tenant_sources",
        evidence_id="EV-SOURCE-001",
        payload=source,
    )

    manifest = record["payload"]["source_manifest"]
    assert manifest["schema_version"] == 1
    assert manifest["source_uri"] == source["source_uri"]
    assert manifest["source_sha256"] == "a" * 64
    assert manifest["captured_at"] == record["created_at"]
    assert manifest["attestation_method"] == "caller_asserted"
    assert manifest != source["source_manifest"]
    assert chain_store.verify("tenant_sources")["chain_valid"] is True


def test_offline_verifier_rejects_inconsistent_source_manifest_even_if_rehashed(
    chain_store: EvidenceChainStore,
) -> None:
    record = chain_store.add(
        tenant_id="tenant_manifest_check",
        evidence_id="EV-MANIFEST-001",
        payload={
            "source_uri": "https://example.org/report",
            "source_sha256": "b" * 64,
        },
    )
    exported = chain_store.list_records("tenant_manifest_check")
    exported[0]["payload"]["source_manifest"]["source_uri"] = (
        "https://attacker.example/changed"
    )

    # Recompute the entry hash to isolate the verifier's semantic manifest
    # checks from its ordinary cryptographic tamper detection.
    payload_json = EvidenceChainStore._canonical_json(exported[0]["payload"])
    exported[0]["entry_hash"] = EvidenceChainStore._hash_record(
        exported[0]["evidence_id"],
        exported[0]["tenant_id"],
        exported[0]["created_at"],
        payload_json,
        exported[0]["prev_hash"],
    )

    result = EvidenceChainStore.verify_records(exported)
    assert result["chain_valid"] is False
    assert result["error"] == (
        "Source manifest URI does not match the recorded source URI."
    )


def test_legacy_record_without_source_manifest_remains_verifiable(
    chain_store: EvidenceChainStore,
) -> None:
    chain_store.add(
        tenant_id="tenant_legacy_manifest",
        evidence_id="EV-LEGACY-001",
        payload={"claim": "Legacy record without source manifest."},
    )
    result = chain_store.verify("tenant_legacy_manifest")
    assert result["chain_valid"] is True
    assert result["checked_records"] == 1
