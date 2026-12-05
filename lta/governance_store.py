"""Tenant-scoped AI system inventory persistence.

This store is deliberately separate from the immutable gateway audit ledger.
Every query is scoped by the authenticated tenant supplied by the API layer.
"""
from __future__ import annotations

import json
import os
import re
import sqlite3
import threading
from contextlib import closing
import uuid
from datetime import datetime, timezone
from typing import Any, Optional


_SCHEMA_VERSION = 3
_LIFECYCLE = {"draft", "active", "suspended", "retired"}

_REQUIRED_TRIGGER_SQL = {
    "ai_system_versions_no_update": (
        "CREATE TRIGGER ai_system_versions_no_update BEFORE UPDATE ON ai_system_versions "
        "BEGIN SELECT RAISE(ABORT, 'AI system version records are immutable'); END"
    ),
    "ai_system_versions_no_delete": (
        "CREATE TRIGGER ai_system_versions_no_delete BEFORE DELETE ON ai_system_versions "
        "BEGIN SELECT RAISE(ABORT, 'AI system version records are immutable'); END"
    ),
    "governance_events_no_update": (
        "CREATE TRIGGER governance_events_no_update BEFORE UPDATE ON governance_events "
        "BEGIN SELECT RAISE(ABORT, 'governance events are append-only'); END"
    ),
    "governance_events_no_delete": (
        "CREATE TRIGGER governance_events_no_delete BEFORE DELETE ON governance_events "
        "BEGIN SELECT RAISE(ABORT, 'governance events are append-only'); END"
    ),
    "governance_catalogue_releases_no_update": (
        "CREATE TRIGGER governance_catalogue_releases_no_update "
        "BEFORE UPDATE ON governance_catalogue_releases "
        "BEGIN SELECT RAISE(ABORT, 'governance catalogue releases are immutable'); END"
    ),
    "governance_catalogue_releases_no_delete": (
        "CREATE TRIGGER governance_catalogue_releases_no_delete "
        "BEFORE DELETE ON governance_catalogue_releases "
        "BEGIN SELECT RAISE(ABORT, 'governance catalogue releases are immutable'); END"
    ),
    "governance_requirements_no_update": (
        "CREATE TRIGGER governance_requirements_no_update BEFORE UPDATE ON governance_requirements "
        "BEGIN SELECT RAISE(ABORT, 'governance requirements are immutable'); END"
    ),
    "governance_requirements_no_delete": (
        "CREATE TRIGGER governance_requirements_no_delete BEFORE DELETE ON governance_requirements "
        "BEGIN SELECT RAISE(ABORT, 'governance requirements are immutable'); END"
    ),
    "governance_requirement_assessments_no_update": (
        "CREATE TRIGGER governance_requirement_assessments_no_update "
        "BEFORE UPDATE ON governance_requirement_assessments "
        "BEGIN SELECT RAISE(ABORT, 'governance requirement assessments are append-only'); END"
    ),
    "governance_requirement_assessments_no_delete": (
        "CREATE TRIGGER governance_requirement_assessments_no_delete "
        "BEFORE DELETE ON governance_requirement_assessments "
        "BEGIN SELECT RAISE(ABORT, 'governance requirement assessments are append-only'); END"
    ),
}


def _normalize_schema_sql(sql: Optional[str]) -> str:
    """Normalize SQLite DDL whitespace/casing for exact schema comparisons."""
    normalized = re.sub(r"\s+", " ", (sql or "")).strip().rstrip(";")
    normalized = re.sub(r"\bIF NOT EXISTS\b", "", normalized, flags=re.IGNORECASE)
    return re.sub(r"\s+", " ", normalized).strip().casefold()
_ALLOWED_SYSTEM_FIELDS = {
    "name", "description", "intended_purpose", "deployment_context", "lifecycle_status"
}


class GovernanceStoreError(Exception):
    """Base error for governance persistence."""


class GovernanceNotFound(GovernanceStoreError):
    """The tenant-scoped record does not exist."""


class GovernanceConflict(GovernanceStoreError):
    """An optimistic-concurrency version did not match."""


class GovernanceValidationError(GovernanceStoreError):
    """A governance field failed validation."""


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


def _text(value: Any, field: str, *, required: bool = False, limit: int = 4000) -> str:
    if not isinstance(value, str):
        raise GovernanceValidationError(f"{field} must be a string")
    value = value.strip()
    if required and not value:
        raise GovernanceValidationError(f"{field} must not be empty")
    if len(value) > limit:
        raise GovernanceValidationError(f"{field} exceeds {limit} characters")
    return value


class GovernanceStore:
    """SQLite repository with per-operation connections and tenant-scoped SQL."""

    def __init__(self, db_path: str) -> None:
        raw = (db_path or "").strip()
        if not raw or raw == ":memory:":
            raise ValueError("governance database requires a persistent file path")
        if raw.startswith("sqlite:///"):
            raw = raw[len("sqlite:///"):]
        elif raw.startswith("sqlite://"):
            raw = raw[len("sqlite://"):]
        self.db_path = raw
        parent = os.path.dirname(os.path.abspath(self.db_path))
        os.makedirs(parent, exist_ok=True)
        self._lock = threading.RLock()
        self._initialize()
        try:
            os.chmod(self.db_path, 0o600)
        except OSError:
            pass

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(
            self.db_path, timeout=5.0, isolation_level=None, check_same_thread=False
        )
        conn.row_factory = sqlite3.Row
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=5000")
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=FULL")
        return conn

    def _initialize(self) -> None:
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                existing_tables = {
                    row["name"] for row in conn.execute(
                        "SELECT name FROM sqlite_master WHERE type='table' "
                        "AND name NOT LIKE 'sqlite_%'"
                    ).fetchall()
                }
                conn.execute(
                    "CREATE TABLE IF NOT EXISTS governance_schema_version "
                    "(version INTEGER NOT NULL)"
                )
                version_rows = conn.execute(
                    "SELECT version FROM governance_schema_version"
                ).fetchall()
                if len(version_rows) > 1:
                    raise RuntimeError(
                        "Invalid governance schema version metadata; expected exactly one row"
                    )
                if not version_rows:
                    if existing_tables:
                        raise RuntimeError(
                            "Unversioned governance database is not empty; refusing initialization"
                        )
                    starting_version = 0
                else:
                    version_value = version_rows[0]["version"]
                    if not isinstance(version_value, int):
                        raise RuntimeError("Malformed governance schema version metadata")
                    starting_version = version_value
                    if starting_version not in {2, _SCHEMA_VERSION}:
                        raise RuntimeError(
                            "Unsupported governance schema version; refusing automatic migration"
                        )
                    if starting_version in {2, _SCHEMA_VERSION}:
                        base_tables = {
                            "governance_schema_version": {"version"},
                            "ai_systems": {
                                "system_id", "tenant_id", "name", "description",
                                "intended_purpose", "deployment_context", "lifecycle_status",
                                "record_version", "created_at", "updated_at", "created_by", "updated_by",
                            },
                            "ai_system_versions": {
                                "system_version_id", "tenant_id", "system_id", "version_label",
                                "model_provider", "model_name", "model_version", "application_version",
                                "configuration_digest", "valid_from", "valid_to", "change_summary",
                                "change_reason", "created_at", "created_by", "record_version",
                            },
                            "governance_events": {
                                "event_id", "tenant_id", "actor_id", "event_type",
                                "target_type", "target_id", "occurred_at", "event_json",
                            },
                        }
                        expected_tables = set(base_tables)
                        if starting_version == _SCHEMA_VERSION:
                            expected_tables.update({
                                "governance_catalogue_releases",
                                "governance_requirements",
                                "governance_requirement_assessments",
                            })
                            base_tables.update({
                                "governance_catalogue_releases": {
                                    "release_id", "jurisdiction", "legal_instrument", "source_version",
                                    "official_source_uri", "published_at", "effective_from", "effective_to",
                                    "release_status", "content_sha256", "created_at",
                                },
                                "governance_requirements": {
                                    "requirement_id", "release_id", "requirement_key", "article",
                                    "paragraph", "annex", "point", "summary", "applicability_conditions",
                                    "operator_roles_json", "effective_from", "effective_to", "review_status",
                                },
                                "governance_requirement_assessments": {
                                    "assessment_id", "tenant_id", "system_id", "system_version_id",
                                    "requirement_id", "release_id", "applicability", "rationale",
                                    "missing_information", "actor_id", "created_at",
                                    "supersedes_assessment_id", "supersession_reason",
                                },
                            })
                        actual_tables = {
                            row["name"] for row in conn.execute(
                                "SELECT name FROM sqlite_master WHERE type='table' "
                                "AND name NOT LIKE 'sqlite_%'"
                            ).fetchall()
                        }
                        if actual_tables != expected_tables:
                            raise RuntimeError(
                                f"Invalid v{starting_version} governance schema; unexpected table set"
                            )
                        for table, expected_columns in base_tables.items():
                            actual_columns = {
                                row["name"] for row in conn.execute(
                                    f"PRAGMA table_info({table})"
                                ).fetchall()
                            }
                            if actual_columns != expected_columns:
                                raise RuntimeError(
                                    f"Invalid v{starting_version} governance schema; malformed table {table}"
                                )
                        required_triggers = {
                            "ai_system_versions_no_update",
                            "ai_system_versions_no_delete",
                            "governance_events_no_update",
                            "governance_events_no_delete",
                        }
                        if starting_version == _SCHEMA_VERSION:
                            required_triggers.update({
                                "governance_catalogue_releases_no_update",
                                "governance_catalogue_releases_no_delete",
                                "governance_requirements_no_update",
                                "governance_requirements_no_delete",
                                "governance_requirement_assessments_no_update",
                                "governance_requirement_assessments_no_delete",
                            })
                        actual_trigger_sql = {
                            row["name"]: row["sql"]
                            for row in conn.execute(
                                "SELECT name, sql FROM sqlite_master WHERE type='trigger'"
                            ).fetchall()
                        }
                        for trigger_name in required_triggers:
                            actual_sql = actual_trigger_sql.get(trigger_name)
                            expected_sql = _REQUIRED_TRIGGER_SQL[trigger_name]
                            if (
                                actual_sql is None
                                or _normalize_schema_sql(actual_sql)
                                != _normalize_schema_sql(expected_sql)
                            ):
                                raise RuntimeError(
                                    "Invalid v{} governance schema; trigger definition mismatch: {}".format(
                                        starting_version, trigger_name
                                    )
                                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ai_systems (
                        system_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        name TEXT NOT NULL,
                        description TEXT NOT NULL DEFAULT '',
                        intended_purpose TEXT NOT NULL,
                        deployment_context TEXT NOT NULL,
                        lifecycle_status TEXT NOT NULL
                            CHECK (lifecycle_status IN ('draft','active','suspended','retired')),
                        record_version INTEGER NOT NULL DEFAULT 1 CHECK (record_version >= 1),
                        created_at TEXT NOT NULL,
                        updated_at TEXT NOT NULL,
                        created_by TEXT NOT NULL,
                        updated_by TEXT NOT NULL,
                        UNIQUE (tenant_id, system_id)
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_ai_systems_tenant_updated "
                    "ON ai_systems(tenant_id, updated_at DESC, system_id)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS ai_system_versions (
                        system_version_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        system_id TEXT NOT NULL,
                        version_label TEXT NOT NULL,
                        model_provider TEXT NOT NULL DEFAULT '',
                        model_name TEXT NOT NULL DEFAULT '',
                        model_version TEXT NOT NULL DEFAULT '',
                        application_version TEXT NOT NULL DEFAULT '',
                        configuration_digest TEXT NOT NULL DEFAULT '',
                        valid_from TEXT NOT NULL,
                        valid_to TEXT,
                        change_summary TEXT NOT NULL,
                        change_reason TEXT NOT NULL,
                        created_at TEXT NOT NULL,
                        created_by TEXT NOT NULL,
                        record_version INTEGER NOT NULL DEFAULT 1 CHECK (record_version = 1),
                        UNIQUE (tenant_id, system_version_id),
                        FOREIGN KEY (tenant_id, system_id)
                            REFERENCES ai_systems(tenant_id, system_id)
                            ON DELETE RESTRICT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_ai_system_versions_tenant_system "
                    "ON ai_system_versions(tenant_id, system_id, created_at)"
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS ai_system_versions_no_update
                    BEFORE UPDATE ON ai_system_versions
                    BEGIN
                        SELECT RAISE(ABORT, 'AI system version records are immutable');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS ai_system_versions_no_delete
                    BEFORE DELETE ON ai_system_versions
                    BEGIN
                        SELECT RAISE(ABORT, 'AI system version records are immutable');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS governance_events (
                        event_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        actor_id TEXT NOT NULL,
                        event_type TEXT NOT NULL,
                        target_type TEXT NOT NULL,
                        target_id TEXT NOT NULL,
                        occurred_at TEXT NOT NULL,
                        event_json TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_governance_events_tenant_time "
                    "ON governance_events(tenant_id, occurred_at, event_id)"
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS governance_events_no_update
                    BEFORE UPDATE ON governance_events
                    BEGIN
                        SELECT RAISE(ABORT, 'governance events are append-only');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS governance_events_no_delete
                    BEFORE DELETE ON governance_events
                    BEGIN
                        SELECT RAISE(ABORT, 'governance events are append-only');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS governance_catalogue_releases (
                        release_id TEXT PRIMARY KEY,
                        jurisdiction TEXT NOT NULL CHECK (length(trim(jurisdiction)) > 0),
                        legal_instrument TEXT NOT NULL CHECK (length(trim(legal_instrument)) > 0),
                        source_version TEXT NOT NULL CHECK (length(trim(source_version)) > 0),
                        official_source_uri TEXT NOT NULL
                            CHECK (length(trim(official_source_uri)) > 0),
                        published_at TEXT,
                        effective_from TEXT,
                        effective_to TEXT,
                        release_status TEXT NOT NULL
                            CHECK (release_status IN ('draft','reviewed','published','superseded')),
                        content_sha256 TEXT NOT NULL
                            CHECK (
                                length(content_sha256)=64
                                AND content_sha256 NOT GLOB '*[^0-9a-fA-F]*'
                            ),
                        created_at TEXT NOT NULL
                    )
                    """
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS governance_requirements (
                        requirement_id TEXT PRIMARY KEY,
                        release_id TEXT NOT NULL,
                        requirement_key TEXT NOT NULL CHECK (length(trim(requirement_key)) > 0),
                        article TEXT NOT NULL DEFAULT '',
                        paragraph TEXT NOT NULL DEFAULT '',
                        annex TEXT NOT NULL DEFAULT '',
                        point TEXT NOT NULL DEFAULT '',
                        summary TEXT NOT NULL CHECK (length(trim(summary)) > 0),
                        applicability_conditions TEXT NOT NULL
                            CHECK (length(trim(applicability_conditions)) > 0),
                        operator_roles_json TEXT NOT NULL,
                        effective_from TEXT,
                        effective_to TEXT,
                        review_status TEXT NOT NULL
                            CHECK (review_status IN ('unreviewed','reviewed','superseded')),
                        UNIQUE (release_id, requirement_key),
                        UNIQUE (release_id, requirement_id),
                        FOREIGN KEY (release_id)
                            REFERENCES governance_catalogue_releases(release_id)
                            ON DELETE RESTRICT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_governance_requirements_release "
                    "ON governance_requirements(release_id, requirement_key)"
                )
                conn.execute(
                    """
                    CREATE TABLE IF NOT EXISTS governance_requirement_assessments (
                        assessment_id TEXT PRIMARY KEY,
                        tenant_id TEXT NOT NULL,
                        system_id TEXT NOT NULL,
                        system_version_id TEXT NOT NULL,
                        requirement_id TEXT NOT NULL,
                        release_id TEXT NOT NULL,
                        applicability TEXT NOT NULL
                            CHECK (applicability IN ('applicable','not_applicable','undetermined','pending_review')),
                        rationale TEXT NOT NULL CHECK (length(trim(rationale)) > 0),
                        missing_information TEXT NOT NULL DEFAULT '',
                        actor_id TEXT NOT NULL CHECK (length(trim(actor_id)) > 0),
                        created_at TEXT NOT NULL,
                        supersedes_assessment_id TEXT,
                        supersession_reason TEXT NOT NULL DEFAULT '',
                        CHECK (
                            (supersedes_assessment_id IS NULL AND supersession_reason = '')
                            OR
                            (supersedes_assessment_id IS NOT NULL
                             AND length(trim(supersession_reason)) > 0)
                        ),
                        UNIQUE (tenant_id, assessment_id),
                        FOREIGN KEY (tenant_id, system_id)
                            REFERENCES ai_systems(tenant_id, system_id)
                            ON DELETE RESTRICT,
                        FOREIGN KEY (tenant_id, system_version_id)
                            REFERENCES ai_system_versions(tenant_id, system_version_id)
                            ON DELETE RESTRICT,
                        FOREIGN KEY (release_id, requirement_id)
                            REFERENCES governance_requirements(release_id, requirement_id)
                            ON DELETE RESTRICT,
                        FOREIGN KEY (tenant_id, supersedes_assessment_id)
                            REFERENCES governance_requirement_assessments(tenant_id, assessment_id)
                            ON DELETE RESTRICT
                    )
                    """
                )
                conn.execute(
                    "CREATE INDEX IF NOT EXISTS idx_governance_requirement_assessments_tenant_system "
                    "ON governance_requirement_assessments(tenant_id, system_id, created_at, assessment_id)"
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS governance_catalogue_releases_no_update
                    BEFORE UPDATE ON governance_catalogue_releases
                    BEGIN
                        SELECT RAISE(ABORT, 'governance catalogue releases are immutable');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS governance_catalogue_releases_no_delete
                    BEFORE DELETE ON governance_catalogue_releases
                    BEGIN
                        SELECT RAISE(ABORT, 'governance catalogue releases are immutable');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS governance_requirements_no_update
                    BEFORE UPDATE ON governance_requirements
                    BEGIN
                        SELECT RAISE(ABORT, 'governance requirements are immutable');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS governance_requirements_no_delete
                    BEFORE DELETE ON governance_requirements
                    BEGIN
                        SELECT RAISE(ABORT, 'governance requirements are immutable');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS governance_requirement_assessments_no_update
                    BEFORE UPDATE ON governance_requirement_assessments
                    BEGIN
                        SELECT RAISE(ABORT, 'governance requirement assessments are append-only');
                    END
                    """
                )
                conn.execute(
                    """
                    CREATE TRIGGER IF NOT EXISTS governance_requirement_assessments_no_delete
                    BEFORE DELETE ON governance_requirement_assessments
                    BEGIN
                        SELECT RAISE(ABORT, 'governance requirement assessments are append-only');
                    END
                    """
                )
                conn.execute(
                    "CREATE UNIQUE INDEX IF NOT EXISTS idx_governance_assessment_single_successor "
                    "ON governance_requirement_assessments(tenant_id, supersedes_assessment_id) "
                    "WHERE supersedes_assessment_id IS NOT NULL"
                )
                if starting_version in {0, 2}:
                    if starting_version == 0:
                        conn.execute(
                            "INSERT INTO governance_schema_version(version) VALUES (?)",
                            (_SCHEMA_VERSION,),
                        )
                    else:
                        conn.execute(
                            "UPDATE governance_schema_version SET version=? WHERE version=2",
                            (_SCHEMA_VERSION,),
                        )
                conn.execute("COMMIT")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    @staticmethod
    def _row(row: Optional[sqlite3.Row]) -> Optional[dict[str, Any]]:
        return dict(row) if row is not None else None

    @staticmethod
    def _append_event(
        conn: sqlite3.Connection, *, tenant_id: str, actor_id: str,
        event_type: str, target_type: str, target_id: str, occurred_at: str,
        details: dict[str, Any]
    ) -> None:
        event_id = str(uuid.uuid4())
        event = {
            "schema_version": 1,
            "event_id": event_id,
            "tenant_id": tenant_id,
            "actor_id": actor_id,
            "event_type": event_type,
            "target_type": target_type,
            "target_id": target_id,
            "occurred_at": occurred_at,
            "details": details,
        }
        event_json = json.dumps(
            event, sort_keys=True, separators=(",", ":"), ensure_ascii=False
        )
        conn.execute(
            """
            INSERT INTO governance_events (
                event_id, tenant_id, actor_id, event_type, target_type,
                target_id, occurred_at, event_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (event_id, tenant_id, actor_id, event_type, target_type,
             target_id, occurred_at, event_json),
        )

    def list_events(
        self, *, tenant_id: str, limit: int = 100
    ) -> list[dict[str, Any]]:
        limit = max(1, min(int(limit), 500))
        with closing(self._connect()) as conn:
            rows = conn.execute(
                "SELECT event_json FROM governance_events "
                "WHERE tenant_id=? ORDER BY rowid ASC LIMIT ?",
                (tenant_id, limit),
            ).fetchall()
        return [json.loads(row["event_json"]) for row in rows]

    def create_system(
        self, *, tenant_id: str, actor_id: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        if not isinstance(tenant_id, str) or not tenant_id.strip():
            raise GovernanceValidationError("tenant_id is required")
        if not isinstance(actor_id, str) or not actor_id.strip():
            raise GovernanceValidationError("authenticated actor is required")
        name = _text(data.get("name"), "name", required=True, limit=160)
        purpose = _text(data.get("intended_purpose"), "intended_purpose", required=True)
        context = _text(data.get("deployment_context"), "deployment_context", required=True)
        description = _text(data.get("description", ""), "description", limit=2000)
        lifecycle = data.get("lifecycle_status", "draft")
        if lifecycle not in _LIFECYCLE:
            raise GovernanceValidationError("invalid lifecycle_status")
        now, system_id = _now(), str(uuid.uuid4())
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    """
                    INSERT INTO ai_systems (
                        system_id, tenant_id, name, description, intended_purpose,
                        deployment_context, lifecycle_status, record_version,
                        created_at, updated_at, created_by, updated_by
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?)
                    """,
                    (system_id, tenant_id, name, description, purpose, context,
                     lifecycle, now, now, actor_id, actor_id),
                )
                row = conn.execute(
                    "SELECT * FROM ai_systems WHERE tenant_id=? AND system_id=?",
                    (tenant_id, system_id),
                ).fetchone()
                self._append_event(
                    conn, tenant_id=tenant_id, actor_id=actor_id,
                    event_type="ai_system.created", target_type="ai_system",
                    target_id=system_id, occurred_at=now,
                    details={"record_version": 1, "lifecycle_status": lifecycle},
                )
                conn.execute("COMMIT")
                return self._row(row) or {}
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def list_systems(
        self, *, tenant_id: str, limit: int = 50, cursor: Optional[str] = None
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 100))
        params: list[Any] = [tenant_id]
        sql = "SELECT * FROM ai_systems WHERE tenant_id=?"
        if cursor:
            sql += " AND system_id > ?"
            params.append(cursor)
        sql += " ORDER BY system_id ASC LIMIT ?"
        params.append(limit + 1)
        with closing(self._connect()) as conn:
            rows = conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        selected = rows[:limit]
        return {
            "items": [dict(row) for row in selected],
            "next_cursor": selected[-1]["system_id"] if has_more and selected else None,
        }

    def get_system(self, *, tenant_id: str, system_id: str) -> Optional[dict[str, Any]]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM ai_systems WHERE tenant_id=? AND system_id=?",
                (tenant_id, system_id),
            ).fetchone()
        return self._row(row)

    def list_system_versions(
        self, *, tenant_id: str, system_id: str,
        limit: int = 50, cursor: Optional[str] = None
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 100))
        params: list[Any] = [tenant_id, system_id]
        cursor_clause = ""
        if cursor:
            cursor_clause = (
                " AND rowid > (SELECT rowid FROM ai_system_versions "
                "WHERE tenant_id=? AND system_id=? AND system_version_id=?)"
            )
            params.extend([tenant_id, system_id, cursor])
        params.append(limit + 1)
        with closing(self._connect()) as conn:
            system = conn.execute(
                "SELECT 1 FROM ai_systems WHERE tenant_id=? AND system_id=?",
                (tenant_id, system_id),
            ).fetchone()
            if system is None:
                raise GovernanceNotFound("AI system not found")
            if cursor:
                cursor_row = conn.execute(
                    "SELECT 1 FROM ai_system_versions "
                    "WHERE tenant_id=? AND system_id=? AND system_version_id=?",
                    (tenant_id, system_id, cursor),
                ).fetchone()
                if cursor_row is None:
                    raise GovernanceValidationError("invalid version cursor")
            rows = conn.execute(
                "SELECT rowid AS _sequence, * FROM ai_system_versions "
                "WHERE tenant_id=? AND system_id=?" + cursor_clause +
                " ORDER BY rowid ASC LIMIT ?",
                params,
            ).fetchall()
        has_more = len(rows) > limit
        selected = rows[:limit]
        items = []
        for row in selected:
            item = dict(row)
            item.pop("_sequence", None)
            items.append(item)
        return {
            "items": items,
            "next_cursor": selected[-1]["system_version_id"] if has_more and selected else None,
        }

    def update_system(
        self, *, tenant_id: str, actor_id: str, system_id: str,
        expected_version: int, changes: dict[str, Any]
    ) -> dict[str, Any]:
        if isinstance(expected_version, bool) or not isinstance(expected_version, int) or expected_version < 1:
            raise GovernanceValidationError("record_version must be a positive integer")
        unknown = set(changes) - _ALLOWED_SYSTEM_FIELDS
        if unknown:
            raise GovernanceValidationError("unsupported system fields")
        if not changes:
            raise GovernanceValidationError("at least one mutable field is required")
        clean: dict[str, Any] = {}
        for key, value in changes.items():
            if key == "lifecycle_status":
                if value not in _LIFECYCLE:
                    raise GovernanceValidationError("invalid lifecycle_status")
                clean[key] = value
            else:
                limits = {"name": 160, "description": 2000}
                clean[key] = _text(
                    value, key, required=key in {"name", "intended_purpose", "deployment_context"},
                    limit=limits.get(key, 4000)
                )
        now = _now()
        assignments = ", ".join(f"{key}=?" for key in clean)
        params = list(clean.values()) + [now, actor_id, tenant_id, system_id, expected_version]
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                cur = conn.execute(
                    f"UPDATE ai_systems SET {assignments}, updated_at=?, updated_by=?, "
                    "record_version=record_version+1 "
                    "WHERE tenant_id=? AND system_id=? AND record_version=?",
                    params,
                )
                if cur.rowcount != 1:
                    exists = conn.execute(
                        "SELECT 1 FROM ai_systems WHERE tenant_id=? AND system_id=?",
                        (tenant_id, system_id),
                    ).fetchone()
                    if exists is None:
                        raise GovernanceNotFound("AI system not found")
                    raise GovernanceConflict("record_version does not match current version")
                row = conn.execute(
                    "SELECT * FROM ai_systems WHERE tenant_id=? AND system_id=?",
                    (tenant_id, system_id),
                ).fetchone()
                self._append_event(
                    conn, tenant_id=tenant_id, actor_id=actor_id,
                    event_type="ai_system.updated", target_type="ai_system",
                    target_id=system_id, occurred_at=now,
                    details={"record_version": row["record_version"], "changed_fields": sorted(clean)},
                )
                conn.execute("COMMIT")
                return self._row(row) or {}
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def create_system_version(
        self, *, tenant_id: str, actor_id: str, system_id: str,
        data: dict[str, Any]
    ) -> dict[str, Any]:
        version_label = _text(data.get("version_label"), "version_label", required=True, limit=120)
        change_summary = _text(data.get("change_summary"), "change_summary", required=True, limit=2000)
        change_reason = _text(data.get("change_reason"), "change_reason", required=True, limit=2000)
        now = _now()
        version_id = str(uuid.uuid4())
        fields = {
            "model_provider": _text(data.get("model_provider", ""), "model_provider", limit=160),
            "model_name": _text(data.get("model_name", ""), "model_name", limit=160),
            "model_version": _text(data.get("model_version", ""), "model_version", limit=160),
            "application_version": _text(data.get("application_version", ""), "application_version", limit=160),
            "configuration_digest": _text(data.get("configuration_digest", ""), "configuration_digest", limit=128),
            "valid_from": _text(data.get("valid_from", now), "valid_from", required=True, limit=64),
            "valid_to": _text(data.get("valid_to", ""), "valid_to", limit=64) or None,
        }

        def _parse_timestamp(value: str, field: str) -> datetime:
            try:
                parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
            except ValueError as exc:
                raise GovernanceValidationError(
                    f"{field} must be an ISO 8601 timestamp"
                ) from exc
            if parsed.tzinfo is None or parsed.utcoffset() is None:
                raise GovernanceValidationError(
                    f"{field} must include a timezone offset"
                )
            return parsed

        valid_from_dt = _parse_timestamp(fields["valid_from"], "valid_from")
        if fields["valid_to"] is not None:
            valid_to_dt = _parse_timestamp(fields["valid_to"], "valid_to")
            if valid_to_dt < valid_from_dt:
                raise GovernanceValidationError(
                    "valid_to must be greater than or equal to valid_from"
                )

        digest = fields["configuration_digest"]
        if digest and (
            len(digest) != 64
            or any(char not in "0123456789abcdefABCDEF" for char in digest)
        ):
            raise GovernanceValidationError(
                "configuration_digest must be a 64-character SHA-256 hex digest"
            )
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                exists = conn.execute(
                    "SELECT 1 FROM ai_systems WHERE tenant_id=? AND system_id=?",
                    (tenant_id, system_id),
                ).fetchone()
                if exists is None:
                    raise GovernanceNotFound("AI system not found")
                conn.execute(
                    """
                    INSERT INTO ai_system_versions (
                        system_version_id, tenant_id, system_id, version_label,
                        model_provider, model_name, model_version, application_version,
                        configuration_digest, valid_from, valid_to, change_summary,
                        change_reason, created_at, created_by, record_version
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)
                    """,
                    (version_id, tenant_id, system_id, version_label,
                     fields["model_provider"], fields["model_name"], fields["model_version"],
                     fields["application_version"], fields["configuration_digest"],
                     fields["valid_from"], fields["valid_to"], change_summary,
                     change_reason, now, actor_id),
                )
                row = conn.execute(
                    "SELECT * FROM ai_system_versions WHERE tenant_id=? AND system_version_id=?",
                    (tenant_id, version_id),
                ).fetchone()
                self._append_event(
                    conn, tenant_id=tenant_id, actor_id=actor_id,
                    event_type="ai_system.version.created", target_type="ai_system",
                    target_id=system_id, occurred_at=now,
                    details={"system_version_id": version_id, "version_label": version_label},
                )
                conn.execute("COMMIT")
                return self._row(row) or {}
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise


    def list_requirements(
        self, *, limit: int = 50, cursor: Optional[str] = None,
        jurisdiction: Optional[str] = None,
        legal_instrument: Optional[str] = None,
        release_id: Optional[str] = None,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 100))
        clauses = [
            "r.review_status='reviewed'",
            "c.release_status='published'",
        ]
        params: list[Any] = []
        if jurisdiction:
            clauses.append("c.jurisdiction=?")
            params.append(_text(jurisdiction, "jurisdiction", required=True, limit=80))
        if legal_instrument:
            clauses.append("c.legal_instrument=?")
            params.append(_text(legal_instrument, "legal_instrument", required=True, limit=160))
        if release_id:
            clauses.append("r.release_id=?")
            params.append(_text(release_id, "release_id", required=True, limit=128))
        if cursor:
            clauses.append("r.requirement_id > ?")
            params.append(_text(cursor, "cursor", required=True, limit=128))
        params.append(limit + 1)
        sql = (
            "SELECT r.*, c.jurisdiction, c.legal_instrument, c.source_version, "
            "c.official_source_uri, c.content_sha256, c.release_status "
            "FROM governance_requirements r "
            "JOIN governance_catalogue_releases c ON c.release_id=r.release_id "
            "WHERE " + " AND ".join(clauses) +
            " ORDER BY r.requirement_id ASC LIMIT ?"
        )
        with closing(self._connect()) as conn:
            rows = conn.execute(sql, params).fetchall()
        has_more = len(rows) > limit
        selected = rows[:limit]
        return {
            "items": [dict(row) for row in selected],
            "next_cursor": selected[-1]["requirement_id"] if has_more and selected else None,
        }

    def get_requirement(self, *, requirement_id: str) -> Optional[dict[str, Any]]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                """
                SELECT r.*, c.jurisdiction, c.legal_instrument, c.source_version,
                       c.official_source_uri, c.content_sha256, c.release_status
                FROM governance_requirements r
                JOIN governance_catalogue_releases c ON c.release_id=r.release_id
                WHERE r.requirement_id=? AND r.review_status='reviewed'
                  AND c.release_status='published'
                """,
                (requirement_id,),
            ).fetchone()
        return self._row(row)

    def create_requirement_assessment(
        self, *, tenant_id: str, actor_id: str, system_id: str, data: dict[str, Any]
    ) -> dict[str, Any]:
        system_version_id = _text(
            data.get("system_version_id"), "system_version_id", required=True, limit=64
        )
        requirement_id = _text(
            data.get("requirement_id"), "requirement_id", required=True, limit=128
        )
        applicability = data.get("applicability")
        allowed = {"applicable", "not_applicable", "undetermined", "pending_review"}
        if applicability not in allowed:
            raise GovernanceValidationError("invalid applicability")
        rationale = _text(data.get("rationale"), "rationale", required=True, limit=4000)
        missing_information = _text(
            data.get("missing_information", ""), "missing_information", limit=4000
        )
        supersedes_id = _text(
            data.get("supersedes_assessment_id") or "",
            "supersedes_assessment_id", limit=64
        ) or None
        supersession_reason = _text(
            data.get("supersession_reason", ""), "supersession_reason", limit=2000
        )
        if supersedes_id and not supersession_reason:
            raise GovernanceValidationError(
                "supersession_reason is required when superseding an assessment"
            )
        if not supersedes_id and supersession_reason:
            raise GovernanceValidationError(
                "supersession_reason requires supersedes_assessment_id"
            )
        now, assessment_id = _now(), str(uuid.uuid4())
        with self._lock, closing(self._connect()) as conn:
            conn.execute("BEGIN IMMEDIATE")
            try:
                system = conn.execute(
                    "SELECT 1 FROM ai_systems WHERE tenant_id=? AND system_id=?",
                    (tenant_id, system_id),
                ).fetchone()
                version = conn.execute(
                    "SELECT 1 FROM ai_system_versions "
                    "WHERE tenant_id=? AND system_id=? AND system_version_id=?",
                    (tenant_id, system_id, system_version_id),
                ).fetchone()
                if system is None or version is None:
                    raise GovernanceNotFound("AI system version not found")
                requirement = conn.execute(
                    """
                    SELECT r.requirement_id, r.release_id
                    FROM governance_requirements r
                    JOIN governance_catalogue_releases c ON c.release_id=r.release_id
                    WHERE r.requirement_id=? AND r.review_status='reviewed'
                      AND c.release_status='published'
                    """,
                    (requirement_id,),
                ).fetchone()
                if requirement is None:
                    raise GovernanceNotFound("Published reviewed requirement not found")
                if supersedes_id:
                    prior = conn.execute(
                        """
                        SELECT requirement_id, system_id FROM governance_requirement_assessments
                        WHERE tenant_id=? AND assessment_id=?
                        """,
                        (tenant_id, supersedes_id),
                    ).fetchone()
                    if prior is None:
                        raise GovernanceNotFound("Prior assessment not found")
                    if prior["system_id"] != system_id or prior["requirement_id"] != requirement_id:
                        raise GovernanceValidationError(
                            "superseded assessment must concern the same system and requirement"
                        )
                conn.execute(
                    """
                    INSERT INTO governance_requirement_assessments (
                        assessment_id, tenant_id, system_id, system_version_id,
                        requirement_id, release_id, applicability, rationale,
                        missing_information, actor_id, created_at,
                        supersedes_assessment_id, supersession_reason
                    ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        assessment_id, tenant_id, system_id, system_version_id,
                        requirement_id, requirement["release_id"], applicability,
                        rationale, missing_information, actor_id, now,
                        supersedes_id, supersession_reason,
                    ),
                )
                row = conn.execute(
                    "SELECT * FROM governance_requirement_assessments "
                    "WHERE tenant_id=? AND assessment_id=?",
                    (tenant_id, assessment_id),
                ).fetchone()
                self._append_event(
                    conn, tenant_id=tenant_id, actor_id=actor_id,
                    event_type="governance.requirement.assessment.created",
                    target_type="ai_system", target_id=system_id, occurred_at=now,
                    details={
                        "assessment_id": assessment_id,
                        "requirement_id": requirement_id,
                        "applicability": applicability,
                        "supersedes_assessment_id": supersedes_id,
                    },
                )
                conn.execute("COMMIT")
                return self._row(row) or {}
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise

    def list_requirement_assessments(
        self, *, tenant_id: str, system_id: str,
        limit: int = 50, cursor: Optional[str] = None
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 100))
        params: list[Any] = [tenant_id, system_id]
        cursor_clause = ""
        if cursor:
            cursor_clause = (
                " AND rowid > (SELECT rowid FROM governance_requirement_assessments "
                "WHERE tenant_id=? AND system_id=? AND assessment_id=?)"
            )
            params.extend([tenant_id, system_id, _text(cursor, "cursor", required=True, limit=64)])
        params.append(limit + 1)
        with closing(self._connect()) as conn:
            exists = conn.execute(
                "SELECT 1 FROM ai_systems WHERE tenant_id=? AND system_id=?",
                (tenant_id, system_id),
            ).fetchone()
            if exists is None:
                raise GovernanceNotFound("AI system not found")
            if cursor:
                cursor_row = conn.execute(
                    "SELECT 1 FROM governance_requirement_assessments "
                    "WHERE tenant_id=? AND system_id=? AND assessment_id=?",
                    (tenant_id, system_id, cursor),
                ).fetchone()
                if cursor_row is None:
                    raise GovernanceValidationError("invalid assessment cursor")
            rows = conn.execute(
                "SELECT rowid AS _sequence, * FROM governance_requirement_assessments "
                "WHERE tenant_id=? AND system_id=?" + cursor_clause +
                " ORDER BY rowid ASC LIMIT ?",
                params,
            ).fetchall()
        has_more = len(rows) > limit
        selected = rows[:limit]
        items = []
        for row in selected:
            item = dict(row)
            item.pop("_sequence", None)
            items.append(item)
        return {
            "items": items,
            "next_cursor": selected[-1]["assessment_id"] if has_more and selected else None,
        }

    def get_requirement_assessment(
        self, *, tenant_id: str, assessment_id: str
    ) -> Optional[dict[str, Any]]:
        with closing(self._connect()) as conn:
            row = conn.execute(
                "SELECT * FROM governance_requirement_assessments "
                "WHERE tenant_id=? AND assessment_id=?",
                (tenant_id, assessment_id),
            ).fetchone()
        return self._row(row)

    def ping(self) -> bool:
        """Return healthy only when schema metadata is exactly the supported version."""
        try:
            with closing(self._connect()) as conn:
                rows = conn.execute(
                    "SELECT version FROM governance_schema_version"
                ).fetchall()
            return (
                len(rows) == 1
                and type(rows[0]["version"]) is int
                and rows[0]["version"] == _SCHEMA_VERSION
            )
        except (sqlite3.Error, OSError):
            return False
