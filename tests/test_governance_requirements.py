from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from lta.app import create_app
from lta.config import Settings, TenantConfig
from lta.governance_store import (
    GovernanceNotFound,
    GovernanceStore,
    GovernanceValidationError,
)


def _seed_reviewed_requirement(db_path: Path) -> str:
    release_id = "eu-ai-act-2024-1689-2026-12"
    requirement_id = "EU-AIA-2024-1689-ART-09-P1"
    with sqlite3.connect(db_path) as conn:
        conn.execute(
            """
            INSERT INTO governance_catalogue_releases (
                release_id, jurisdiction, legal_instrument, source_version,
                official_source_uri, published_at, effective_from, effective_to,
                release_status, content_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                release_id, "EU", "Regulation (EU) 2024/1689", "consolidated-2026-12",
                "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
                "2024-07-12", "2026-08-02", None, "published",
                hashlib.sha256(b"reviewed fixture").hexdigest(),
                "2026-12-04T00:00:00+00:00",
            ),
        )
        conn.execute(
            """
            INSERT INTO governance_requirements (
                requirement_id, release_id, requirement_key, article, paragraph,
                summary, applicability_conditions, operator_roles_json,
                review_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                requirement_id, release_id, requirement_id, "9", "1",
                "Establish a risk management system.",
                "Applies only where the cited legal obligation applies to the operator and system.",
                json.dumps(["provider"], separators=(",", ":")), "reviewed",
            ),
        )
    return requirement_id


def _settings(tmp_path: Path) -> Settings:
    tenants = {}
    for tenant_id, key, role in (
        ("tenant-a", "tenant-a-key-123456789", "admin"),
        ("tenant-b", "tenant-b-key-123456789", "admin"),
        ("tenant-a-reader", "tenant-a-reader-key-123", "client"),
    ):
        digest = hashlib.sha256(key.encode()).hexdigest()
        tenants[digest] = TenantConfig(tenant_id=tenant_id, key_hash=digest, role=role)
    return Settings(
        audit_db_url=f"sqlite:///{tmp_path / 'audit.db'}",
        governance_db_path=str(tmp_path / "governance.db"),
        redis_url=None,
        tenants=tenants,
    )


def _headers(key: str) -> dict[str, str]:
    return {"X-API-Key": key}


def _create_system_and_version(store: GovernanceStore) -> tuple[str, str]:
    system = store.create_system(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        data={
            "name": "Claims assistant",
            "intended_purpose": "Summarise claims for trained staff.",
            "deployment_context": "Authenticated internal portal.",
        },
    )
    version = store.create_system_version(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system["system_id"],
        data={
            "version_label": "v1",
            "change_summary": "Initial registration",
            "change_reason": "Initial registration",
        },
    )
    return system["system_id"], version["system_version_id"]


def test_v2_migration_preserves_inventory_versions_and_events(tmp_path: Path) -> None:
    db = tmp_path / "governance.db"
    store = GovernanceStore(str(db))
    system_id, version_id = _create_system_and_version(store)
    before_events = store.list_events(tenant_id="tenant-a")
    with sqlite3.connect(db) as conn:
        for table in (
            "governance_catalogue_releases",
            "governance_requirements",
            "governance_requirement_assessments",
        ):
            conn.execute(f"DROP TABLE {table}")
        conn.execute("UPDATE governance_schema_version SET version=2")

    migrated = GovernanceStore(str(db))
    assert migrated.get_system(tenant_id="tenant-a", system_id=system_id) is not None
    assert migrated.list_system_versions(
        tenant_id="tenant-a", system_id=system_id
    )["items"][0]["system_version_id"] == version_id
    assert migrated.list_events(tenant_id="tenant-a") == before_events
    reopened = GovernanceStore(str(db))
    assert reopened.ping() is True
    assert reopened.list_events(tenant_id="tenant-a") == before_events
    with sqlite3.connect(db) as conn:
        assert conn.execute(
            "SELECT version FROM governance_schema_version"
        ).fetchone()[0] == 3
        assert conn.execute("PRAGMA foreign_key_check").fetchall() == []


def test_v2_migration_rolls_back_on_registry_schema_conflict(tmp_path: Path) -> None:
    db = tmp_path / "broken-v2.db"
    store = GovernanceStore(str(db))
    with sqlite3.connect(db) as conn:
        for table in (
            "governance_catalogue_releases",
            "governance_requirements",
            "governance_requirement_assessments",
        ):
            conn.execute(f"DROP TABLE {table}")
        conn.execute("UPDATE governance_schema_version SET version=2")
        conn.execute(
            "CREATE TABLE governance_requirements (requirement_id TEXT PRIMARY KEY, release_id TEXT NOT NULL)"
        )

    with pytest.raises(sqlite3.OperationalError):
        GovernanceStore(str(db))
    with sqlite3.connect(db) as conn:
        assert conn.execute(
            "SELECT version FROM governance_schema_version"
        ).fetchone()[0] == 2
        assert conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table' "
            "AND name='governance_catalogue_releases'"
        ).fetchone() is None
        columns = {
            row[1] for row in conn.execute(
                "PRAGMA table_info(governance_requirements)"
            ).fetchall()
        }
        assert columns == {"requirement_id", "release_id"}



def test_catalogue_digest_must_be_sha256_hex(tmp_path: Path) -> None:
    db = tmp_path / "governance.db"
    GovernanceStore(str(db))
    with sqlite3.connect(db) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO governance_catalogue_releases (
                    release_id, jurisdiction, legal_instrument, source_version,
                    official_source_uri, release_status, content_sha256, created_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    "bad-digest", "EU", "Regulation", "fixture",
                    "https://example.invalid/source", "draft", "not-a-digest",
                    "2026-12-04T00:00:00+00:00",
                ),
            )


def test_v3_schema_corruption_fails_closed(tmp_path: Path) -> None:
    db = tmp_path / "governance.db"
    GovernanceStore(str(db))
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE governance_requirements")
    with pytest.raises(RuntimeError, match="Invalid v3 governance schema"):
        GovernanceStore(str(db))


def test_requirement_catalogue_hides_unreviewed_or_unpublished_entries(tmp_path: Path) -> None:
    db = tmp_path / "governance.db"
    store = GovernanceStore(str(db))
    requirement_id = _seed_reviewed_requirement(db)
    assert store.get_requirement(requirement_id=requirement_id)["release_status"] == "published"
    assert len(store.list_requirements()["items"]) == 1
    with sqlite3.connect(db) as conn:
        conn.execute(
            """
            INSERT INTO governance_requirements (
                requirement_id, release_id, requirement_key, summary,
                applicability_conditions, operator_roles_json, review_status
            ) VALUES (?, ?, ?, ?, ?, ?, ?)
            """,
            (
                "UNREVIEWED-ENTRY", "eu-ai-act-2024-1689-2026-12",
                "UNREVIEWED-ENTRY", "Not reviewed", "Unknown",
                "[]", "unreviewed",
            ),
        )
    assert store.get_requirement(requirement_id="UNREVIEWED-ENTRY") is None
    assert len(store.list_requirements()["items"]) == 1


def test_requirement_assessments_are_tenant_scoped_append_only_and_supersedable(
    tmp_path: Path,
) -> None:
    db = tmp_path / "governance.db"
    store = GovernanceStore(str(db))
    requirement_id = _seed_reviewed_requirement(db)
    system_id, version_id = _create_system_and_version(store)
    first = store.create_requirement_assessment(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system_id,
        data={
            "system_version_id": version_id,
            "requirement_id": requirement_id,
            "applicability": "undetermined",
            "rationale": "Deployment facts are incomplete.",
            "missing_information": "Operator role needs confirmation.",
        },
    )
    assert store.get_requirement_assessment(
        tenant_id="tenant-b", assessment_id=first["assessment_id"]
    ) is None
    with pytest.raises(GovernanceNotFound):
        store.create_requirement_assessment(
            tenant_id="tenant-b",
            actor_id="api-key:principal-b",
            system_id=system_id,
            data={
                "system_version_id": version_id,
                "requirement_id": requirement_id,
                "applicability": "applicable",
                "rationale": "Foreign tenant attempt.",
            },
        )
    with pytest.raises(GovernanceValidationError):
        store.create_requirement_assessment(
            tenant_id="tenant-a",
            actor_id="api-key:principal-a",
            system_id=system_id,
            data={
                "system_version_id": version_id,
                "requirement_id": requirement_id,
                "applicability": "not_applicable",
                "rationale": "Insufficient facts.",
                "supersedes_assessment_id": first["assessment_id"],
            },
        )
    second = store.create_requirement_assessment(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system_id,
        data={
            "system_version_id": version_id,
            "requirement_id": requirement_id,
            "applicability": "not_applicable",
            "rationale": "A documented legal analysis found this obligation outside the assessed scope.",
            "supersedes_assessment_id": first["assessment_id"],
            "supersession_reason": "Corrected after scope review.",
        },
    )
    assert second["supersedes_assessment_id"] == first["assessment_id"]
    history = store.list_requirement_assessments(
        tenant_id="tenant-a", system_id=system_id
    )
    assert [x["assessment_id"] for x in history["items"]] == [
        first["assessment_id"], second["assessment_id"]
    ]
    with sqlite3.connect(db) as conn:
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "UPDATE governance_requirement_assessments SET rationale='tampered' "
                "WHERE assessment_id=?",
                (first["assessment_id"],),
            )
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "DELETE FROM governance_requirement_assessments WHERE assessment_id=?",
                (first["assessment_id"],),
            )


def test_requirement_api_tenant_scope_and_admin_write_boundary(tmp_path: Path) -> None:
    db = tmp_path / "governance.db"
    store = GovernanceStore(str(db))
    requirement_id = _seed_reviewed_requirement(db)
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        created = client.post(
            "/api/v1/governance/systems",
            headers=_headers("tenant-a-key-123456789"),
            json={
                "name": "Claims assistant",
                "intended_purpose": "Summarise claims.",
                "deployment_context": "Internal portal.",
            },
        )
        system_id = created.json()["system_id"]
        version = client.post(
            f"/api/v1/governance/systems/{system_id}/versions",
            headers=_headers("tenant-a-key-123456789"),
            json={
                "version_label": "v1",
                "change_summary": "Initial registration",
                "change_reason": "Initial registration",
            },
        ).json()
        catalogue = client.get(
            "/api/v1/governance/requirements",
            headers=_headers("tenant-a-key-123456789"),
        )
        assert catalogue.status_code == 200
        assert catalogue.json()["items"][0]["requirement_id"] == requirement_id
        payload = {
            "system_version_id": version["system_version_id"],
            "requirement_id": requirement_id,
            "applicability": "undetermined",
            "rationale": "Awaiting deployment details.",
        }
        write = client.post(
            f"/api/v1/governance/systems/{system_id}/requirements",
            headers=_headers("tenant-a-key-123456789"),
            json=payload,
        )
        assert write.status_code == 201
        assessment_id = write.json()["assessment_id"]
        foreign = client.get(
            f"/api/v1/governance/requirement-assessments/{assessment_id}",
            headers=_headers("tenant-b-key-123456789"),
        )
        assert foreign.status_code == 404
        reader_write = client.post(
            f"/api/v1/governance/systems/{system_id}/requirements",
            headers=_headers("tenant-a-reader-key-123"),
            json=payload,
        )
        assert reader_write.status_code == 403
        history = client.get(
            f"/api/v1/governance/systems/{system_id}/requirements",
            headers=_headers("tenant-a-key-123456789"),
        )
        assert history.status_code == 200
        assert len(history.json()["items"]) == 1
