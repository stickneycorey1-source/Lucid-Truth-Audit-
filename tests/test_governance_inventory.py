from __future__ import annotations

import hashlib
import sqlite3
from pathlib import Path

from fastapi.testclient import TestClient

from lta.app import create_app
from lta.config import Settings, TenantConfig
from lta.governance_store import GovernanceConflict, GovernanceNotFound, GovernanceStore, GovernanceValidationError


def _settings(tmp_path: Path) -> Settings:
    tenants = {}
    for tenant_id, key, role in (
        ("tenant-a", "tenant-a-key-123456789", "admin"),
        ("tenant-b", "tenant-b-key-123456789", "admin"),
        ("tenant-a-reader", "tenant-a-reader-key-123", "client"),
    ):
        digest = hashlib.sha256(key.encode()).hexdigest()
        tenants[digest] = TenantConfig(
            tenant_id=tenant_id,
            key_hash=digest,
            role=role,
        )
    return Settings(
        audit_db_url=f"sqlite:///{tmp_path / 'audit.db'}",
        governance_db_path=str(tmp_path / "governance.db"),
        redis_url=None,
        tenants=tenants,
    )


def _headers(key: str) -> dict[str, str]:
    return {"X-API-Key": key}


def _system_payload() -> dict[str, str]:
    return {
        "name": "Claims assistant",
        "description": "Internal claims triage assistant",
        "intended_purpose": "Summarise incoming insurance claims for trained staff.",
        "deployment_context": "Used by claims staff in an authenticated internal portal.",
        "lifecycle_status": "draft",
    }


def test_store_tenant_scoping_persistence_and_optimistic_concurrency(tmp_path: Path) -> None:
    db = tmp_path / "governance.db"
    store = GovernanceStore(str(db))
    created = store.create_system(
        tenant_id="tenant-a", actor_id="api-key:principal-a", data=_system_payload()
    )
    system_id = created["system_id"]

    assert store.get_system(tenant_id="tenant-a", system_id=system_id)["name"] == "Claims assistant"
    assert store.get_system(tenant_id="tenant-b", system_id=system_id) is None

    updated = store.update_system(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system_id,
        expected_version=1,
        changes={"description": "Updated description"},
    )
    assert updated["record_version"] == 2
    try:
        store.update_system(
            tenant_id="tenant-a",
            actor_id="api-key:principal-a",
            system_id=system_id,
            expected_version=1,
            changes={"description": "Stale update"},
        )
    except GovernanceConflict:
        pass
    else:
        raise AssertionError("stale update must conflict")

    reopened = GovernanceStore(str(db))
    assert reopened.get_system(tenant_id="tenant-a", system_id=system_id)["record_version"] == 2
    assert reopened.ping() is True


def test_store_rejects_cross_tenant_version_link(tmp_path: Path) -> None:
    store = GovernanceStore(str(tmp_path / "governance.db"))
    try:
        store.create_system_version(
            tenant_id="tenant-b",
            actor_id="api-key:principal-b",
            system_id="not-owned-by-tenant-b",
            data={
                "version_label": "v1",
                "change_summary": "Initial version",
                "change_reason": "Initial registration",
            },
        )
    except GovernanceNotFound:
        pass
    else:
        raise AssertionError("cross-tenant relationship must not resolve")


def test_governance_api_enforces_tenant_scope_and_admin_write_role(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        created = client.post(
            "/api/v1/governance/systems",
            headers=_headers("tenant-a-key-123456789"),
            json=_system_payload(),
        )
        assert created.status_code == 201
        system_id = created.json()["system_id"]
        assert created.json()["created_by"].startswith("api-key:")

        own = client.get(
            f"/api/v1/governance/systems/{system_id}",
            headers=_headers("tenant-a-key-123456789"),
        )
        assert own.status_code == 200

        foreign = client.get(
            f"/api/v1/governance/systems/{system_id}",
            headers=_headers("tenant-b-key-123456789"),
        )
        assert foreign.status_code == 404

        foreign_list = client.get(
            "/api/v1/governance/systems",
            headers=_headers("tenant-b-key-123456789"),
        )
        assert foreign_list.status_code == 200
        assert foreign_list.json()["items"] == []

        reader_write = client.post(
            "/api/v1/governance/systems",
            headers=_headers("tenant-a-reader-key-123"),
            json=_system_payload(),
        )
        assert reader_write.status_code == 403

        updated = client.patch(
            f"/api/v1/governance/systems/{system_id}",
            headers=_headers("tenant-a-key-123456789"),
            json={"record_version": 1, "description": "Revised"},
        )
        assert updated.status_code == 200
        assert updated.json()["record_version"] == 2

        stale = client.patch(
            f"/api/v1/governance/systems/{system_id}",
            headers=_headers("tenant-a-key-123456789"),
            json={"record_version": 1, "description": "Stale"},
        )
        assert stale.status_code == 409

        version = client.post(
            f"/api/v1/governance/systems/{system_id}/versions",
            headers=_headers("tenant-a-key-123456789"),
            json={
                "version_label": "2026.1",
                "model_provider": "Example Provider",
                "model_name": "Example Model",
                "change_summary": "Initial registered model version",
                "change_reason": "Initial inventory entry",
            },
        )
        assert version.status_code == 201
        assert version.json()["record_version"] == 1

        detail = client.get(
            f"/api/v1/governance/systems/{system_id}",
            headers=_headers("tenant-a-key-123456789"),
        )
        assert "versions" not in detail.json()
        history = client.get(
            f"/api/v1/governance/systems/{system_id}/versions",
            headers=_headers("tenant-a-key-123456789"),
        )
        assert len(history.json()["items"]) == 1


def test_governance_api_rejects_unknown_fields_and_missing_auth(tmp_path: Path) -> None:
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        no_auth = client.get("/api/v1/governance/systems")
        assert no_auth.status_code == 403

        extra = _system_payload() | {"tenant_id": "tenant-b"}
        rejected = client.post(
            "/api/v1/governance/systems",
            headers=_headers("tenant-a-key-123456789"),
            json=extra,
        )
        assert rejected.status_code == 422



def test_system_version_records_are_immutable_at_database_layer(tmp_path: Path) -> None:
    import sqlite3

    db = tmp_path / "governance.db"
    store = GovernanceStore(str(db))
    system = store.create_system(
        tenant_id="tenant-a", actor_id="api-key:principal-a", data=_system_payload()
    )
    version = store.create_system_version(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system["system_id"],
        data={
            "version_label": "v1",
            "change_summary": "Initial version",
            "change_reason": "Initial registration",
        },
    )
    with sqlite3.connect(db) as conn:
        try:
            conn.execute(
                "UPDATE ai_system_versions SET version_label='tampered' WHERE system_version_id=?",
                (version["system_version_id"],),
            )
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("version update must be rejected by database trigger")
        try:
            conn.execute(
                "DELETE FROM ai_system_versions WHERE system_version_id=?",
                (version["system_version_id"],),
            )
        except sqlite3.IntegrityError:
            pass
        else:
            raise AssertionError("version deletion must be rejected by database trigger")


def test_governance_events_are_transactional_tenant_scoped_and_append_only(tmp_path: Path) -> None:
    db = tmp_path / "governance.db"
    store = GovernanceStore(str(db))
    system = store.create_system(
        tenant_id="tenant-a", actor_id="api-key:principal-a", data=_system_payload()
    )
    store.update_system(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system["system_id"],
        expected_version=1,
        changes={"description": "Updated"},
    )
    events = store.list_events(tenant_id="tenant-a")
    assert [event["event_type"] for event in events] == [
        "ai_system.created", "ai_system.updated"
    ]
    assert store.list_events(tenant_id="tenant-b") == []
    assert all(event["actor_id"] == "api-key:principal-a" for event in events)

    with sqlite3.connect(db) as conn:
        for statement in (
            "UPDATE governance_events SET event_type='forged' WHERE event_id=?",
            "DELETE FROM governance_events WHERE event_id=?",
        ):
            try:
                conn.execute(statement, (events[0]["event_id"],))
            except sqlite3.IntegrityError:
                pass
            else:
                raise AssertionError("governance event mutation must be rejected")



def test_system_version_creation_emits_governance_event(tmp_path: Path) -> None:
    store = GovernanceStore(str(tmp_path / "governance.db"))
    system = store.create_system(
        tenant_id="tenant-a", actor_id="api-key:principal-a", data=_system_payload()
    )
    version = store.create_system_version(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system["system_id"],
        data={
            "version_label": "v1",
            "change_summary": "Initial version",
            "change_reason": "Initial registration",
        },
    )

    events = store.list_events(tenant_id="tenant-a")
    assert [event["event_type"] for event in events] == [
        "ai_system.created", "ai_system.version.created"
    ]
    version_event = events[-1]
    assert version_event["target_id"] == system["system_id"]
    assert version_event["details"] == {
        "system_version_id": version["system_version_id"],
        "version_label": "v1",
    }
    assert version_event["actor_id"] == "api-key:principal-a"
    assert store.list_events(tenant_id="tenant-b") == []


def test_unsupported_governance_schema_version_fails_closed(tmp_path: Path) -> None:
    db = tmp_path / "legacy-governance.db"
    with sqlite3.connect(db) as conn:
        conn.execute(
            "CREATE TABLE governance_schema_version (version INTEGER NOT NULL)"
        )
        conn.execute(
            "INSERT INTO governance_schema_version(version) VALUES (1)"
        )

    try:
        GovernanceStore(str(db))
    except RuntimeError as exc:
        assert "refusing automatic migration" in str(exc)
    else:
        raise AssertionError("unsupported schema version must fail closed")

    with sqlite3.connect(db) as conn:
        version = conn.execute(
            "SELECT version FROM governance_schema_version"
        ).fetchone()[0]
        tables = {
            row[0]
            for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            )
        }
    assert version == 1
    assert "ai_systems" not in tables




def test_system_create_rolls_back_when_event_append_fails(tmp_path: Path) -> None:
    db = tmp_path / "governance.db"
    store = GovernanceStore(str(db))
    with sqlite3.connect(db) as conn:
        conn.execute(
            """
            CREATE TRIGGER reject_governance_event_insert
            BEFORE INSERT ON governance_events
            BEGIN
                SELECT RAISE(ABORT, 'simulated event journal failure');
            END
            """
        )

    try:
        store.create_system(
            tenant_id="tenant-a",
            actor_id="api-key:principal-a",
            data=_system_payload(),
        )
    except sqlite3.IntegrityError as exc:
        assert "simulated event journal failure" in str(exc)
    else:
        raise AssertionError("event journal failure must abort system creation")

    with sqlite3.connect(db) as conn:
        system_count = conn.execute(
            "SELECT COUNT(*) FROM ai_systems WHERE tenant_id='tenant-a'"
        ).fetchone()[0]
        event_count = conn.execute(
            "SELECT COUNT(*) FROM governance_events WHERE tenant_id='tenant-a'"
        ).fetchone()[0]
    assert system_count == 0
    assert event_count == 0



def test_failed_system_mutation_does_not_emit_governance_event(tmp_path: Path) -> None:
    store = GovernanceStore(str(tmp_path / "governance.db"))
    try:
        store.create_system(
            tenant_id="tenant-a",
            actor_id="api-key:principal-a",
            data={"name": "", "intended_purpose": "purpose", "deployment_context": "context"},
        )
    except GovernanceValidationError:
        pass
    else:
        raise AssertionError("invalid system create must fail")
    assert store.list_events(tenant_id="tenant-a") == []



def test_governance_events_preserve_insertion_order_for_equal_timestamps(
    tmp_path: Path, monkeypatch
) -> None:
    import lta.governance_store as governance_module

    fixed_time = "2026-12-04T12:00:00.000+00:00"
    monkeypatch.setattr(governance_module, "_now", lambda: fixed_time)
    store = GovernanceStore(str(tmp_path / "governance.db"))
    system = store.create_system(
        tenant_id="tenant-a", actor_id="api-key:principal-a", data=_system_payload()
    )
    store.update_system(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system["system_id"],
        expected_version=1,
        changes={"description": "Second event"},
    )
    events = store.list_events(tenant_id="tenant-a")
    assert [event["event_type"] for event in events] == [
        "ai_system.created", "ai_system.updated"
    ]


def test_system_version_rejects_invalid_timestamps_and_configuration_digest(
    tmp_path: Path,
) -> None:
    store = GovernanceStore(str(tmp_path / "governance.db"))
    system = store.create_system(
        tenant_id="tenant-a", actor_id="api-key:principal-a", data=_system_payload()
    )
    base = {
        "version_label": "v1",
        "change_summary": "Version registration",
        "change_reason": "Initial registration",
    }
    invalid_payloads = (
        base | {"valid_from": "not-a-date"},
        base | {"valid_from": "2026-12-04T12:00:00"},
        base | {
            "valid_from": "2026-12-05T12:00:00Z",
            "valid_to": "2026-12-04T12:00:00Z",
        },
        base | {"configuration_digest": "not-a-sha256"},
    )
    for payload in invalid_payloads:
        try:
            store.create_system_version(
                tenant_id="tenant-a",
                actor_id="api-key:principal-a",
                system_id=system["system_id"],
                data=payload,
            )
        except GovernanceValidationError:
            pass
        else:
            raise AssertionError(f"invalid version metadata must be rejected: {payload}")
    assert store.list_system_versions(
        tenant_id="tenant-a", system_id=system["system_id"]
    )["items"] == []
    assert [event["event_type"] for event in store.list_events(tenant_id="tenant-a")] == [
        "ai_system.created"
    ]



def test_system_version_history_is_paginated_and_in_insertion_order(tmp_path: Path) -> None:
    import lta.governance_store as governance_module

    fixed_time = "2026-12-04T12:00:00.000+00:00"
    original_now = governance_module._now
    governance_module._now = lambda: fixed_time
    try:
        store = GovernanceStore(str(tmp_path / "governance.db"))
        system = store.create_system(
            tenant_id="tenant-a", actor_id="api-key:principal-a", data=_system_payload()
        )
        created = []
        for label in ("v1", "v2", "v3"):
            created.append(store.create_system_version(
                tenant_id="tenant-a",
                actor_id="api-key:principal-a",
                system_id=system["system_id"],
                data={
                    "version_label": label,
                    "change_summary": f"Register {label}",
                    "change_reason": "Test insertion order",
                },
            ))
        first = store.list_system_versions(
            tenant_id="tenant-a", system_id=system["system_id"], limit=2
        )
        assert [item["system_version_id"] for item in first["items"]] == [
            item["system_version_id"] for item in created[:2]
        ]
        assert first["next_cursor"] == created[1]["system_version_id"]
        second = store.list_system_versions(
            tenant_id="tenant-a", system_id=system["system_id"],
            limit=2, cursor=first["next_cursor"],
        )
        assert [item["system_version_id"] for item in second["items"]] == [
            created[2]["system_version_id"]
        ]
        assert second["next_cursor"] is None
        assert store.get_system(
            tenant_id="tenant-a", system_id=system["system_id"]
        ).get("versions") is None
    finally:
        governance_module._now = original_now


def test_system_version_history_enforces_tenant_scope_and_cursor_scope(
    tmp_path: Path,
) -> None:
    store = GovernanceStore(str(tmp_path / "governance.db"))
    system = store.create_system(
        tenant_id="tenant-a", actor_id="api-key:principal-a", data=_system_payload()
    )
    version = store.create_system_version(
        tenant_id="tenant-a",
        actor_id="api-key:principal-a",
        system_id=system["system_id"],
        data={
            "version_label": "v1",
            "change_summary": "Initial version",
            "change_reason": "Initial registration",
        },
    )
    try:
        store.list_system_versions(
            tenant_id="tenant-b", system_id=system["system_id"]
        )
    except GovernanceNotFound:
        pass
    else:
        raise AssertionError("foreign system must not resolve")
    try:
        store.list_system_versions(
            tenant_id="tenant-a", system_id=system["system_id"],
            cursor="not-a-tenant-owned-version",
        )
    except GovernanceValidationError:
        pass
    else:
        raise AssertionError("unknown version cursor must be rejected")
    try:
        store.list_system_versions(
            tenant_id="tenant-b", system_id=system["system_id"]
        )
    except GovernanceNotFound:
        pass
    else:
        raise AssertionError("foreign system must not resolve")


def test_governance_versions_endpoint_is_paginated_and_tenant_scoped(
    tmp_path: Path,
) -> None:
    app = create_app(_settings(tmp_path))
    with TestClient(app) as client:
        created = client.post(
            "/api/v1/governance/systems",
            headers=_headers("tenant-a-key-123456789"),
            json=_system_payload(),
        )
        assert created.status_code == 201
        system_id = created.json()["system_id"]
        version_ids = []
        for label in ("v1", "v2", "v3"):
            response = client.post(
                f"/api/v1/governance/systems/{system_id}/versions",
                headers=_headers("tenant-a-key-123456789"),
                json={
                    "version_label": label,
                    "change_summary": f"Register {label}",
                    "change_reason": "Pagination test",
                },
            )
            assert response.status_code == 201
            version_ids.append(response.json()["system_version_id"])
        first = client.get(
            f"/api/v1/governance/systems/{system_id}/versions?limit=2",
            headers=_headers("tenant-a-key-123456789"),
        )
        assert first.status_code == 200
        assert [item["system_version_id"] for item in first.json()["items"]] == version_ids[:2]
        cursor = first.json()["next_cursor"]
        second = client.get(
            f"/api/v1/governance/systems/{system_id}/versions?limit=2&cursor={cursor}",
            headers=_headers("tenant-a-key-123456789"),
        )
        assert second.status_code == 200
        assert [item["system_version_id"] for item in second.json()["items"]] == version_ids[2:]
        foreign = client.get(
            f"/api/v1/governance/systems/{system_id}/versions",
            headers=_headers("tenant-b-key-123456789"),
        )
        assert foreign.status_code == 404
