import sqlite3

import pytest

from lta.governance_store import GovernanceStore


def test_duplicate_governance_schema_version_rows_fail_closed(tmp_path):
    db = tmp_path / "duplicate-schema-version.db"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE governance_schema_version (version INTEGER NOT NULL)"
        )
        conn.executemany(
            "INSERT INTO governance_schema_version(version) VALUES (?)",
            [(2,), (2,)],
        )

    with pytest.raises(RuntimeError, match="expected exactly one row"):
        GovernanceStore(str(db))

    with sqlite3.connect(db) as conn:
        versions = conn.execute(
            "SELECT version FROM governance_schema_version"
        ).fetchall()
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }

    assert versions == [(2,), (2,)]
    assert "ai_systems" not in tables



def test_weakened_governance_trigger_definition_fails_closed(tmp_path):
    db = tmp_path / "weakened-trigger.db"
    GovernanceStore(str(db))

    with sqlite3.connect(db) as conn:
        conn.execute("DROP TRIGGER ai_system_versions_no_update")
        conn.execute(
            """
            CREATE TRIGGER ai_system_versions_no_update
            BEFORE UPDATE ON ai_system_versions
            BEGIN
                SELECT 1;
            END
            """
        )

    with pytest.raises(RuntimeError, match="trigger definition mismatch"):
        GovernanceStore(str(db))
