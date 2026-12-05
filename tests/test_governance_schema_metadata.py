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


def test_governance_schema_ping_requires_exact_supported_version(tmp_path):
    db = tmp_path / "schema-ping.db"
    store = GovernanceStore(str(db))

    assert store.ping() is True

    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE governance_schema_version SET version=2")
    assert store.ping() is False

    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE governance_schema_version SET version=3")
        conn.execute("INSERT INTO governance_schema_version(version) VALUES (3)")
    assert store.ping() is False

    with sqlite3.connect(db) as conn:
        conn.execute("DELETE FROM governance_schema_version")
    assert store.ping() is False


def test_governance_schema_ping_rejects_non_integer_version(tmp_path):
    db = tmp_path / "schema-ping-malformed.db"
    store = GovernanceStore(str(db))

    with sqlite3.connect(db) as conn:
        conn.execute("UPDATE governance_schema_version SET version='not-an-integer'")
    assert store.ping() is False
