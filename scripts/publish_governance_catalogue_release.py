#!/usr/bin/env python3
"""Publish a validated governance catalogue package into an existing LTA v3 store.

The GitHub approval reference is operator-supplied evidence. This offline tool
does not authenticate the reviewer or query GitHub to verify approval state.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import re
import sqlite3
import sys
import tempfile
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

from lta.governance_store import GovernanceStore
from scripts.validate_governance_catalogue_release import (
    CatalogueValidationError,
    validate_package,
)


class CataloguePublicationError(RuntimeError):
    """Raised when a catalogue package cannot be published safely."""


def _canonical_json(value: object) -> str:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _validate_approval_reference(value: str) -> str:
    try:
        parsed = urlparse(value)
        port = parsed.port
    except (TypeError, ValueError) as exc:
        raise CataloguePublicationError(
            "approval reference must be an HTTPS GitHub pull-request URL"
        ) from exc

    match = re.fullmatch(
        r"/([A-Za-z0-9_.-]+)/([A-Za-z0-9_.-]+)/pull/([0-9]+)",
        parsed.path,
    )
    if (
        parsed.scheme.lower() != "https"
        or (parsed.hostname or "").lower() != "github.com"
        or parsed.username is not None
        or parsed.password is not None
        or port not in (None, 443)
        or parsed.query
        or parsed.fragment
        or match is None
        or parsed.netloc.lower() not in {"github.com", "github.com:443"}
    ):
        raise CataloguePublicationError(
            "approval reference must be an HTTPS GitHub pull-request URL without credentials or a non-default port"
        )
    return value


def _normalized_sql(value: str) -> str:
    return re.sub(r"\s+", "", value).casefold()


def _preflight_existing_v3_database(db_path: Path) -> None:
    """Verify the complete v3 schema and append-only trigger bodies read-only."""
    if not db_path.is_file() or db_path.stat().st_size == 0:
        raise CataloguePublicationError(
            "governance database must be an existing initialized schema-v3 database"
        )

    expected_columns = {
        "governance_schema_version": {"version"},
        "ai_systems": {
            "system_id", "tenant_id", "name", "description", "intended_purpose",
            "deployment_context", "lifecycle_status", "record_version", "created_at",
            "updated_at", "created_by", "updated_by",
        },
        "ai_system_versions": {
            "system_version_id", "tenant_id", "system_id", "version_label",
            "model_provider", "model_name", "model_version", "application_version",
            "configuration_digest", "valid_from", "valid_to", "change_summary",
            "change_reason", "created_at", "created_by", "record_version",
        },
        "governance_events": {
            "event_id", "tenant_id", "actor_id", "event_type", "target_type",
            "target_id", "occurred_at", "event_json",
        },
        "governance_catalogue_releases": {
            "release_id", "jurisdiction", "legal_instrument", "source_version",
            "official_source_uri", "published_at", "effective_from", "effective_to",
            "release_status", "content_sha256", "created_at",
        },
        "governance_requirements": {
            "requirement_id", "release_id", "requirement_key", "article", "paragraph",
            "annex", "point", "summary", "applicability_conditions", "operator_roles_json",
            "effective_from", "effective_to", "review_status",
        },
        "governance_requirement_assessments": {
            "assessment_id", "tenant_id", "system_id", "system_version_id",
            "requirement_id", "release_id", "applicability", "rationale",
            "missing_information", "actor_id", "created_at", "supersedes_assessment_id",
            "supersession_reason",
        },
    }
    trigger_contract = {
        "ai_system_versions_no_update": (
            "ai_system_versions", "UPDATE", "AI system version records are immutable"
        ),
        "ai_system_versions_no_delete": (
            "ai_system_versions", "DELETE", "AI system version records are immutable"
        ),
        "governance_events_no_update": (
            "governance_events", "UPDATE", "governance events are append-only"
        ),
        "governance_events_no_delete": (
            "governance_events", "DELETE", "governance events are append-only"
        ),
        "governance_catalogue_releases_no_update": (
            "governance_catalogue_releases", "UPDATE",
            "governance catalogue releases are immutable"
        ),
        "governance_catalogue_releases_no_delete": (
            "governance_catalogue_releases", "DELETE",
            "governance catalogue releases are immutable"
        ),
        "governance_requirements_no_update": (
            "governance_requirements", "UPDATE", "governance requirements are immutable"
        ),
        "governance_requirements_no_delete": (
            "governance_requirements", "DELETE", "governance requirements are immutable"
        ),
        "governance_requirement_assessments_no_update": (
            "governance_requirement_assessments", "UPDATE",
            "governance requirement assessments are append-only"
        ),
        "governance_requirement_assessments_no_delete": (
            "governance_requirement_assessments", "DELETE",
            "governance requirement assessments are append-only"
        ),
    }

    uri = db_path.as_uri() + "?mode=ro"
    try:
        conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        try:
            conn.row_factory = sqlite3.Row
            tables = {
                row["name"] for row in conn.execute(
                    "SELECT name FROM sqlite_master WHERE type='table' "
                    "AND name NOT LIKE 'sqlite_%'"
                ).fetchall()
            }
            if tables != set(expected_columns):
                raise CataloguePublicationError(
                    "target database does not match the complete governance schema-v3 table set"
                )

            for table, required in expected_columns.items():
                actual = {
                    row["name"] for row in conn.execute(
                        f"PRAGMA table_info({table})"
                    ).fetchall()
                }
                if actual != required:
                    raise CataloguePublicationError(
                        f"target database has an invalid schema-v3 column contract for {table}"
                    )

            # Validate the actual v3 column contract, not merely column names.
            # SQLite reports TEXT PRIMARY KEY columns with notnull=0 unless the
            # DDL also says NOT NULL; keep primary-key membership separate.
            primary_keys = {
                # The version table deliberately has no primary key; its single
                # NOT NULL row is enforced by GovernanceStore initialization.
                "governance_schema_version": set(),
                "ai_systems": {"system_id"},
                "ai_system_versions": {"system_version_id"},
                "governance_events": {"event_id"},
                "governance_catalogue_releases": {"release_id"},
                "governance_requirements": {"requirement_id"},
                "governance_requirement_assessments": {"assessment_id"},
            }
            nullable_columns = {
                "ai_system_versions": {"valid_to"},
                "governance_catalogue_releases": {"published_at", "effective_from", "effective_to"},
                "governance_requirements": {"effective_from", "effective_to"},
                "governance_requirement_assessments": {"supersedes_assessment_id"},
            }
            integer_columns = {
                "governance_schema_version": {"version"},
                "ai_systems": {"record_version"},
                "ai_system_versions": {"record_version"},
            }
            default_values = {
                ("ai_systems", "description"): "''",
                ("ai_systems", "record_version"): "1",
                ("ai_system_versions", "model_provider"): "''",
                ("ai_system_versions", "model_name"): "''",
                ("ai_system_versions", "model_version"): "''",
                ("ai_system_versions", "application_version"): "''",
                ("ai_system_versions", "configuration_digest"): "''",
                ("ai_system_versions", "record_version"): "1",
                ("governance_requirements", "article"): "''",
                ("governance_requirements", "paragraph"): "''",
                ("governance_requirements", "annex"): "''",
                ("governance_requirements", "point"): "''",
                ("governance_requirement_assessments", "missing_information"): "''",
                ("governance_requirement_assessments", "supersession_reason"): "''",
            }
            for table, names in expected_columns.items():
                rows = conn.execute(f"PRAGMA table_info({table})").fetchall()
                for row in rows:
                    name = row["name"]
                    expected_type = "INTEGER" if name in integer_columns.get(table, set()) else "TEXT"
                    expected_notnull = int(name not in primary_keys[table] and name not in nullable_columns.get(table, set()))
                    expected_default = default_values.get((table, name))
                    if (
                        row["type"].upper() != expected_type
                        or row["notnull"] != expected_notnull
                        or row["dflt_value"] != expected_default
                        or row["pk"] != int(name in primary_keys[table])
                    ):
                        raise CataloguePublicationError(
                            f"target database has invalid schema-v3 column metadata for {table}.{name}"
                        )

            # Foreign-key actions and composite key order are part of the contract.
            expected_foreign_keys = {
                "ai_system_versions": {("ai_systems", "tenant_id", "tenant_id", "RESTRICT"), ("ai_systems", "system_id", "system_id", "RESTRICT")},
                "governance_requirements": {("governance_catalogue_releases", "release_id", "release_id", "RESTRICT")},
                "governance_requirement_assessments": {
                    ("ai_systems", "tenant_id", "tenant_id", "RESTRICT"),
                    ("ai_systems", "system_id", "system_id", "RESTRICT"),
                    ("ai_system_versions", "tenant_id", "tenant_id", "RESTRICT"),
                    ("ai_system_versions", "system_version_id", "system_version_id", "RESTRICT"),
                    ("governance_requirements", "release_id", "release_id", "RESTRICT"),
                    ("governance_requirements", "requirement_id", "requirement_id", "RESTRICT"),
                    ("governance_requirement_assessments", "tenant_id", "tenant_id", "RESTRICT"),
                    ("governance_requirement_assessments", "supersedes_assessment_id", "assessment_id", "RESTRICT"),
                },
            }
            for table in expected_columns:
                actual_fks = {
                    (row["table"], row["from"], row["to"], row["on_delete"].upper())
                    for row in conn.execute(f"PRAGMA foreign_key_list({table})").fetchall()
                }
                if actual_fks != expected_foreign_keys.get(table, set()):
                    raise CataloguePublicationError(
                        f"target database has an invalid schema-v3 foreign-key contract for {table}"
                    )

            # Verify required named indexes, including sort order and the partial
            # unique successor guard. Also verify UNIQUE constraints via index metadata.
            expected_indexes = {
                "idx_ai_systems_tenant_updated": ("ai_systems", "CREATE INDEX idx_ai_systems_tenant_updated ON ai_systems(tenant_id, updated_at DESC, system_id)"),
                "idx_ai_system_versions_tenant_system": ("ai_system_versions", "CREATE INDEX idx_ai_system_versions_tenant_system ON ai_system_versions(tenant_id, system_id, created_at)"),
                "idx_governance_events_tenant_time": ("governance_events", "CREATE INDEX idx_governance_events_tenant_time ON governance_events(tenant_id, occurred_at, event_id)"),
                "idx_governance_requirements_release": ("governance_requirements", "CREATE INDEX idx_governance_requirements_release ON governance_requirements(release_id, requirement_key)"),
                "idx_governance_requirement_assessments_tenant_system": ("governance_requirement_assessments", "CREATE INDEX idx_governance_requirement_assessments_tenant_system ON governance_requirement_assessments(tenant_id, system_id, created_at, assessment_id)"),
                "idx_governance_assessment_single_successor": ("governance_requirement_assessments", "CREATE UNIQUE INDEX idx_governance_assessment_single_successor ON governance_requirement_assessments(tenant_id, supersedes_assessment_id) WHERE supersedes_assessment_id IS NOT NULL"),
            }
            index_rows = {
                row["name"]: row for row in conn.execute(
                    "SELECT name, tbl_name, sql FROM sqlite_master WHERE type='index' AND sql IS NOT NULL"
                ).fetchall()
            }
            for name, (table, expected_sql) in expected_indexes.items():
                row = index_rows.get(name)
                if row is None or row["tbl_name"] != table or _normalized_sql(row["sql"]) != _normalized_sql(expected_sql):
                    raise CataloguePublicationError(
                        f"target database has a missing or invalid schema-v3 index: {name}"
                    )

            expected_unique_columns = {
                "ai_systems": {("system_id",), ("tenant_id", "system_id")},
                "ai_system_versions": {("system_version_id",), ("tenant_id", "system_version_id")},
                "governance_events": {("event_id",)},
                "governance_catalogue_releases": {("release_id",)},
                "governance_requirements": {("requirement_id",), ("release_id", "requirement_key"), ("release_id", "requirement_id")},
                "governance_requirement_assessments": {("assessment_id",), ("tenant_id", "assessment_id")},
            }
            for table, required_unique in expected_unique_columns.items():
                actual_unique = set()
                for idx in conn.execute(f"PRAGMA index_list({table})").fetchall():
                    if idx["unique"]:
                        cols = tuple(
                            item["name"] for item in conn.execute(
                                f"PRAGMA index_info({idx['name']})"
                            ).fetchall()
                        )
                        actual_unique.add(cols)
                if not required_unique.issubset(actual_unique):
                    raise CataloguePublicationError(
                        f"target database has a missing schema-v3 UNIQUE constraint for {table}"
                    )

            # CHECK clauses are not exposed through PRAGMA; require each expected
            # expression in the canonical sqlite_master table definition.
            required_checks = {
                "ai_systems": ["lifecycle_statusin('draft','active','suspended','retired')", "record_version>=1"],
                "ai_system_versions": ["record_version=1"],
                "governance_catalogue_releases": [
                    "length(trim(jurisdiction))>0", "length(trim(legal_instrument))>0",
                    "length(trim(source_version))>0", "length(trim(official_source_uri))>0",
                    "release_statusin('draft','reviewed','published','superseded')",
                    "length(content_sha256)=64", "content_sha256notglob'*[^0-9a-fA-F]*'",
                ],
                "governance_requirements": [
                    "length(trim(requirement_key))>0", "length(trim(summary))>0",
                    "length(trim(applicability_conditions))>0",
                    "review_statusin('unreviewed','reviewed','superseded')",
                ],
                "governance_requirement_assessments": [
                    "applicabilityin('applicable','not_applicable','undetermined','pending_review')",
                    "length(trim(rationale))>0", "length(trim(actor_id))>0",
                    "supersedes_assessment_idisnullandsupersession_reason=''",
                    "supersedes_assessment_idisnotnullandlength(trim(supersession_reason))>0",
                ],
            }
            for table, fragments in required_checks.items():
                row = conn.execute(
                    "SELECT sql FROM sqlite_master WHERE type='table' AND name=?",
                    (table,),
                ).fetchone()
                normalized = _normalized_sql(row["sql"] or "") if row else ""
                if any(_normalized_sql(fragment) not in normalized for fragment in fragments):
                    raise CataloguePublicationError(
                        f"target database has a missing or invalid schema-v3 CHECK constraint for {table}"
                    )

            versions = conn.execute(
                "SELECT version FROM governance_schema_version"
            ).fetchall()
            if len(versions) != 1 or versions[0]["version"] != 3:
                raise CataloguePublicationError(
                    "publication requires exactly one governance schema version 3 row"
                )

            triggers = {
                row["name"]: row for row in conn.execute(
                    "SELECT name, tbl_name, sql FROM sqlite_master WHERE type='trigger'"
                ).fetchall()
            }
            if set(triggers) != set(trigger_contract):
                raise CataloguePublicationError(
                    "target database does not match the complete governance schema-v3 trigger set"
                )
            for name, (table, operation, message) in trigger_contract.items():
                row = triggers[name]
                expected_sql = (
                    f"CREATE TRIGGER {name} BEFORE {operation} ON {table} "
                    f"BEGIN SELECT RAISE(ABORT, '{message}'); END"
                )
                if (
                    row["tbl_name"] != table
                    or _normalized_sql(row["sql"]) != _normalized_sql(expected_sql)
                ):
                    raise CataloguePublicationError(
                        f"target database has an invalid append-only trigger definition: {name}"
                    )

            # Compare the complete stored DDL against a fresh schema produced by
            # the application itself. This catches semantic changes that metadata
            # subsets cannot detect: split/reordered composite FKs, weakened CHECK
            # expressions, extra UNIQUE constraints, altered indexes, and triggers.
            # Exact SQL comparison is intentional: this publisher accepts only the
            # schema emitted by this version of GovernanceStore.
            with tempfile.TemporaryDirectory(prefix="lta-v3-schema-") as temp_dir:
                reference_path = Path(temp_dir) / "reference.db"
                GovernanceStore(str(reference_path))
                reference = sqlite3.connect(
                    reference_path.as_uri() + "?mode=ro", uri=True, timeout=5.0
                )
                try:
                    schema_query = (
                        "SELECT type, name, tbl_name, sql FROM sqlite_master "
                        "WHERE type IN ('table', 'index', 'trigger', 'view') "
                        "AND name NOT LIKE 'sqlite_%' AND sql IS NOT NULL "
                        "ORDER BY type, name"
                    )
                    expected_ddl = reference.execute(schema_query).fetchall()
                finally:
                    reference.close()
            actual_ddl = [tuple(row) for row in conn.execute(schema_query).fetchall()]
            if actual_ddl != expected_ddl:
                raise CataloguePublicationError(
                    "target database DDL does not exactly match the GovernanceStore schema-v3 contract"
                )

            foreign_key_violations = conn.execute("PRAGMA foreign_key_check").fetchall()
            if foreign_key_violations:
                raise CataloguePublicationError(
                    "governance database contains foreign-key integrity violations"
                )

            check = conn.execute("PRAGMA quick_check").fetchone()
            if not check or check[0] != "ok":
                raise CataloguePublicationError(
                    "governance database integrity check failed"
                )
        finally:
            conn.close()
    except sqlite3.Error as exc:
        raise CataloguePublicationError(
            "cannot inspect target as a complete initialized governance schema-v3 database"
        ) from exc


def _expected_requirement_rows(release_id: str, requirements: list[dict]) -> list[tuple]:
    rows = []
    for item in requirements:
        rows.append((
            item["requirement_id"], release_id, item["requirement_key"],
            item.get("article") or "", item.get("paragraph") or "",
            item.get("annex") or "", item.get("point") or "", item["summary"],
            item["applicability_conditions"], _canonical_json(item["operator_roles"]),
            item.get("effective_from"), item.get("effective_to"), "reviewed",
        ))
    return sorted(rows, key=lambda row: (row[0], row[2]))


def _verify_exact_replay(
    conn: sqlite3.Connection, *, release: dict, requirements: list[dict],
    validation: dict, canonical_manifest: str, source_bytes: bytes,
    approval_reference: str,
) -> bool:
    release_id = release["release_id"]
    stored_release = conn.execute(
        """SELECT release_id, jurisdiction, legal_instrument, source_version,
                  official_source_uri, published_at, effective_from, effective_to,
                  release_status, content_sha256
           FROM governance_catalogue_releases WHERE release_id=?""",
        (release_id,),
    ).fetchone()
    expected_release = (
        release_id, release["jurisdiction"], release["legal_instrument"],
        release["source_version"], release["official_source_uri"],
        release.get("published_at"), release.get("effective_from"),
        release.get("effective_to"), "published", validation["catalogue_sha256"],
    )
    if stored_release is None or tuple(stored_release) != expected_release:
        return False

    event_rows = conn.execute(
        """SELECT event_id, tenant_id, actor_id, event_type, target_type,
                  target_id, occurred_at, event_json
           FROM governance_events
           WHERE tenant_id=? AND event_type=? AND target_id=?""",
        ("__catalogue__", "governance.catalogue.release.published", release_id),
    ).fetchall()
    if len(event_rows) != 1:
        return False
    row = event_rows[0]
    try:
        event = json.loads(row["event_json"])
    except (TypeError, json.JSONDecodeError):
        return False
    expected_details = {
        "release_id": release_id,
        "catalogue_sha256": validation["catalogue_sha256"],
        "source_sha256": validation["source_sha256"],
        "source_snapshot": release["source_snapshot"],
        "source_snapshot_base64": base64.b64encode(source_bytes).decode("ascii"),
        "requirement_count": validation["requirement_count"],
        "manifest_json": canonical_manifest,
        "approval_reference": approval_reference,
        "approval_verification": "operator_asserted_not_independently_authenticated",
    }
    if (
        event.get("schema_version") != 1
        or event.get("event_id") != row["event_id"]
        or event.get("tenant_id") != row["tenant_id"]
        or event.get("actor_id") != row["actor_id"]
        or event.get("event_type") != row["event_type"]
        or event.get("target_type") != row["target_type"]
        or event.get("target_id") != row["target_id"]
        or event.get("occurred_at") != row["occurred_at"]
        or event.get("details") != expected_details
        or row["tenant_id"] != "__catalogue__"
        or row["actor_id"] != "offline-catalogue-publisher"
        or row["target_type"] != "governance_catalogue_release"
    ):
        return False

    stored_requirements = conn.execute(
        """SELECT requirement_id, release_id, requirement_key, article, paragraph,
                  annex, point, summary, applicability_conditions, operator_roles_json,
                  effective_from, effective_to, review_status
           FROM governance_requirements WHERE release_id=?""",
        (release_id,),
    ).fetchall()
    actual_rows = sorted(
        [tuple(item) for item in stored_requirements],
        key=lambda item: (item[0], item[2]),
    )
    return actual_rows == _expected_requirement_rows(release_id, requirements)


def publish_package(
    *, db_path: Path, manifest_path: Path, approval_reference: str,
    confirm_approval_reviewed: bool,
) -> dict[str, object]:
    if not confirm_approval_reviewed:
        raise CataloguePublicationError(
            "explicit confirmation of the repository approval check is required"
        )
    approval_reference = _validate_approval_reference(approval_reference)
    db_path = db_path.resolve()
    manifest_path = manifest_path.resolve()
    if not db_path.is_file():
        raise CataloguePublicationError("governance database does not exist")
    if not manifest_path.is_file():
        raise CataloguePublicationError("catalogue manifest does not exist")

    _preflight_existing_v3_database(db_path)
    validation = validate_package(manifest_path, require_publishable=True)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    canonical_manifest = _canonical_json(manifest)
    manifest_digest = hashlib.sha256(canonical_manifest.encode("utf-8")).hexdigest()
    if manifest_digest != validation["catalogue_sha256"]:
        raise CataloguePublicationError("manifest changed during validation")
    release = manifest["release"]
    requirements = manifest["requirements"]

    # Capture the exact source bytes bound into the publication event. A later
    # replacement of the external package path cannot change these retained bytes.
    source_path = (manifest_path.parent / release["source_snapshot"]).resolve()
    source_bytes = source_path.read_bytes()
    source_digest = hashlib.sha256(source_bytes).hexdigest()
    if source_digest != validation["source_sha256"]:
        raise CataloguePublicationError("source snapshot changed during validation")

    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    event_id = str(uuid.uuid4())
    event_details = {
        "release_id": release["release_id"],
        "catalogue_sha256": validation["catalogue_sha256"],
        "source_sha256": validation["source_sha256"],
        "source_snapshot": release["source_snapshot"],
        "source_snapshot_base64": base64.b64encode(source_bytes).decode("ascii"),
        "requirement_count": validation["requirement_count"],
        "manifest_json": canonical_manifest,
        "approval_reference": approval_reference,
        "approval_verification": "operator_asserted_not_independently_authenticated",
    }
    event = {
        "schema_version": 1,
        "event_id": event_id,
        "tenant_id": "__catalogue__",
        "actor_id": "offline-catalogue-publisher",
        "event_type": "governance.catalogue.release.published",
        "target_type": "governance_catalogue_release",
        "target_id": release["release_id"],
        "occurred_at": now,
        "details": event_details,
    }
    event_json = _canonical_json(event)

    conn = sqlite3.connect(str(db_path), timeout=10.0, isolation_level=None)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys=ON")
        conn.execute("PRAGMA busy_timeout=10000")
        conn.execute("BEGIN IMMEDIATE")

        # Re-run the complete read-only schema contract after acquiring the write
        # reservation. This closes the preflight-to-transaction schema-change gap.
        _preflight_existing_v3_database(db_path)

        existing = conn.execute(
            "SELECT release_id FROM governance_catalogue_releases WHERE release_id=?",
            (release["release_id"],),
        ).fetchone()
        if existing is not None:
            if _verify_exact_replay(
                conn, release=release, requirements=requirements, validation=validation,
                canonical_manifest=canonical_manifest, source_bytes=source_bytes,
                approval_reference=approval_reference,
            ):
                conn.execute("COMMIT")
                return {
                    **validation, "published": True, "idempotent": True,
                    "release_id": release["release_id"],
                }
            raise CataloguePublicationError(
                "release_id already exists with different, incomplete, or inconsistent state"
            )

        conn.execute(
            """INSERT INTO governance_catalogue_releases (
                release_id, jurisdiction, legal_instrument, source_version,
                official_source_uri, published_at, effective_from, effective_to,
                release_status, content_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'published', ?, ?)""",
            (
                release["release_id"], release["jurisdiction"], release["legal_instrument"],
                release["source_version"], release["official_source_uri"],
                release.get("published_at"), release.get("effective_from"),
                release.get("effective_to"), validation["catalogue_sha256"], now,
            ),
        )
        for item in requirements:
            conn.execute(
                """INSERT INTO governance_requirements (
                    requirement_id, release_id, requirement_key, article, paragraph,
                    annex, point, summary, applicability_conditions,
                    operator_roles_json, effective_from, effective_to, review_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'reviewed')""",
                (
                    item["requirement_id"], release["release_id"], item["requirement_key"],
                    item.get("article") or "", item.get("paragraph") or "",
                    item.get("annex") or "", item.get("point") or "", item["summary"],
                    item["applicability_conditions"], _canonical_json(item["operator_roles"]),
                    item.get("effective_from"), item.get("effective_to"),
                ),
            )
        conn.execute(
            """INSERT INTO governance_events (
                event_id, tenant_id, actor_id, event_type, target_type,
                target_id, occurred_at, event_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            (
                event_id, "__catalogue__", "offline-catalogue-publisher",
                "governance.catalogue.release.published", "governance_catalogue_release",
                release["release_id"], now, event_json,
            ),
        )
        conn.execute("COMMIT")
        return {
            **validation, "published": True, "idempotent": False,
            "release_id": release["release_id"],
        }
    except Exception:
        if conn.in_transaction:
            conn.execute("ROLLBACK")
        raise
    finally:
        conn.close()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--db", required=True, type=Path, help="existing LTA governance SQLite database")
    parser.add_argument("--manifest", required=True, type=Path, help="validated catalogue-manifest.json")
    parser.add_argument(
        "--approval-reference", required=True,
        help="GitHub pull-request URL whose approval state was independently checked by the operator",
    )
    parser.add_argument(
        "--confirm-approval-reviewed", action="store_true",
        help="confirm that the operator checked the actual authorized GitHub approval state",
    )
    args = parser.parse_args()
    try:
        result = publish_package(
            db_path=args.db,
            manifest_path=args.manifest,
            approval_reference=args.approval_reference,
            confirm_approval_reviewed=args.confirm_approval_reviewed,
        )
    except (CatalogueValidationError, CataloguePublicationError, OSError, sqlite3.Error, ValueError, RuntimeError) as exc:
        print(json.dumps({"published": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps(result, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
