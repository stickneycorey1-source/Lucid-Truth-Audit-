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
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlparse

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

        version_rows = conn.execute(
            "SELECT version FROM governance_schema_version"
        ).fetchall()
        if len(version_rows) != 1 or version_rows[0]["version"] != 3:
            raise CataloguePublicationError(
                "publication requires exactly one governance schema version 3 row"
            )
        required_tables = {
            "governance_catalogue_releases", "governance_requirements", "governance_events",
        }
        actual_tables = {
            row["name"] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if not required_tables.issubset(actual_tables):
            raise CataloguePublicationError("governance database schema is incomplete")
        required_triggers = {
            "governance_catalogue_releases_no_update",
            "governance_catalogue_releases_no_delete",
            "governance_requirements_no_update",
            "governance_requirements_no_delete",
            "governance_events_no_update",
            "governance_events_no_delete",
        }
        actual_triggers = {
            row["name"] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='trigger'"
            ).fetchall()
        }
        if not required_triggers.issubset(actual_triggers):
            raise CataloguePublicationError("governance database is missing append-only triggers")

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
