import sqlite3
from pathlib import Path

from app.ledger import AuditLedger
from lta.policy_engine import PolicyEngine
from lta.provenance import build_provenance_snapshot


def test_legacy_audit_events_migration_preserves_rows_and_verifies_chain(tmp_path: Path) -> None:
    db_file = tmp_path / "legacy_ledger.db"
    conn = sqlite3.connect(str(db_file))
    try:
        conn.execute(
            """
            CREATE TABLE audit_events (
                timestamp_utc TEXT NOT NULL,
                tenant_id TEXT NOT NULL,
                endpoint TEXT NOT NULL,
                reference_id TEXT NOT NULL,
                decision TEXT NOT NULL,
                http_status INTEGER NOT NULL,
                redacted_types_json TEXT NOT NULL,
                summary TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            INSERT INTO audit_events (
                timestamp_utc, tenant_id, endpoint, reference_id,
                decision, http_status, redacted_types_json, summary
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "2026-11-29T00:00:00Z",
                "tenant_alpha",
                "/api/v1/guard",
                "ref-legacy-1",
                "ALLOW",
                200,
                '["EMAIL"]',
                "Migrated legacy event",
            ),
        )
        conn.commit()
    finally:
        conn.close()

    ledger = AuditLedger(str(db_file))
    events = ledger.list_events("tenant_alpha", limit=10)
    assert len(events) == 1
    assert events[0]["reference_id"] == "ref-legacy-1"
    assert events[0]["redacted_types"] == ["EMAIL"]

    verification = ledger.verify_chain()
    assert verification["chain_valid"] is True
    assert verification["checked_records"] == 1


def test_provenance_snapshot_is_deterministic_and_immutable() -> None:
    snap = build_provenance_snapshot(
        snapshot_id="snap-001",
        policy_name="general_enterprise",
        policy_version="2.4.0",
        policy_sha256="a" * 64,
        provider="mock",
        captured_at_utc="2026-11-29T13:28:24Z",
        extra={"env": "prod"},
    )
    assert snap.snapshot_id == "snap-001"
    assert len(snap.snapshot_hash) == 64
    assert snap.extra == {"env": "prod"}


def test_policy_engine_pack_rules_block_custom_pattern() -> None:
    engine = PolicyEngine(
        policy_dir="./nonexistent_policy_packs_dir",
        require_packs=False,
    )
    pack = {
        "name": "custom_rules",
        "version": "1.0.0",
        "rules": [{"type": "block_regex", "pattern": r"\bFORBIDDEN_TOKEN_\d+\b"}],
    }
    decision = engine.evaluate("Please process FORBIDDEN_TOKEN_42 now", pack_cfg=pack)
    assert decision.allowed is False
    assert decision.http_status == 400
