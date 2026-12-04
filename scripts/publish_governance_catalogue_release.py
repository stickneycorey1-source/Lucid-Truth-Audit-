#!/usr/bin/env python3
"""Publish a validated governance catalogue package into an existing LTA v3 store.

The GitHub approval reference is operator-supplied evidence. This offline tool
does not authenticate the reviewer or query GitHub to verify approval state.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sqlite3
import sys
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
    parsed = urlparse(value)
    parts = [part for part in parsed.path.split("/") if part]
    if (
        parsed.scheme != "https"
        or parsed.hostname != "github.com"
        or len(parts) != 4
        or parts[2] != "pull"
        or not parts[3].isdigit()
        or parsed.query
        or parsed.fragment
    ):
        raise CataloguePublicationError(
            "approval reference must be an HTTPS GitHub pull-request URL"
        )
    return value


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

    # Reuse GovernanceStore's strict v3 schema and trigger validation.
    # Never publish into an unversioned, malformed, or unsupported database.
    GovernanceStore(str(db_path))
    validation = validate_package(manifest_path, require_publishable=True)
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    canonical_manifest = _canonical_json(manifest)
    manifest_digest = hashlib.sha256(canonical_manifest.encode("utf-8")).hexdigest()
    if manifest_digest != validation["catalogue_sha256"]:
        raise CataloguePublicationError("canonical manifest digest mismatch")

    release = manifest["release"]
    requirements = manifest["requirements"]
    now = datetime.now(timezone.utc).isoformat(timespec="milliseconds")
    event_id = str(uuid.uuid4())
    event_details = {
        "release_id": release["release_id"],
        "catalogue_sha256": validation["catalogue_sha256"],
        "source_sha256": validation["source_sha256"],
        "source_snapshot": release["source_snapshot"],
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
            "governance_catalogue_releases",
            "governance_requirements",
            "governance_events",
        }
        actual_tables = {
            row["name"] for row in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table'"
            ).fetchall()
        }
        if not required_tables.issubset(actual_tables):
            raise CataloguePublicationError("governance database schema is incomplete")

        existing = conn.execute(
            "SELECT content_sha256, release_status FROM governance_catalogue_releases "
            "WHERE release_id=?",
            (release["release_id"],),
        ).fetchone()
        if existing is not None:
            prior_event = conn.execute(
                "SELECT event_json FROM governance_events "
                "WHERE tenant_id=? AND event_type=? AND target_id=?",
                (
                    "__catalogue__",
                    "governance.catalogue.release.published",
                    release["release_id"],
                ),
            ).fetchone()
            if (
                existing["release_status"] == "published"
                and existing["content_sha256"] == validation["catalogue_sha256"]
                and prior_event is not None
            ):
                prior = json.loads(prior_event["event_json"])
                prior_details = prior.get("details", {})
                if (
                    prior_details.get("manifest_json") == canonical_manifest
                    and prior_details.get("source_sha256") == validation["source_sha256"]
                ):
                    conn.execute("COMMIT")
                    return {
                        **validation,
                        "published": True,
                        "idempotent": True,
                        "release_id": release["release_id"],
                    }
            raise CataloguePublicationError(
                "release_id already exists with different, incomplete, or non-published state"
            )

        conn.execute(
            """
            INSERT INTO governance_catalogue_releases (
                release_id, jurisdiction, legal_instrument, source_version,
                official_source_uri, published_at, effective_from, effective_to,
                release_status, content_sha256, created_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'published', ?, ?)
            """,
            (
                release["release_id"], release["jurisdiction"],
                release["legal_instrument"], release["source_version"],
                release["official_source_uri"], release.get("published_at"),
                release.get("effective_from"), release.get("effective_to"),
                validation["catalogue_sha256"], now,
            ),
        )

        for item in requirements:
            conn.execute(
                """
                INSERT INTO governance_requirements (
                    requirement_id, release_id, requirement_key, article, paragraph,
                    annex, point, summary, applicability_conditions,
                    operator_roles_json, effective_from, effective_to, review_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'reviewed')
                """,
                (
                    item["requirement_id"], release["release_id"],
                    item["requirement_key"], item.get("article") or "",
                    item.get("paragraph") or "", item.get("annex") or "",
                    item.get("point") or "", item["summary"],
                    item["applicability_conditions"],
                    _canonical_json(item["operator_roles"]),
                    item.get("effective_from"), item.get("effective_to"),
                ),
            )

        conn.execute(
            """
            INSERT INTO governance_events (
                event_id, tenant_id, actor_id, event_type, target_type,
                target_id, occurred_at, event_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                event_id, "__catalogue__", "offline-catalogue-publisher",
                "governance.catalogue.release.published",
                "governance_catalogue_release", release["release_id"], now, event_json,
            ),
        )
        conn.execute("COMMIT")
        return {
            **validation,
            "published": True,
            "idempotent": False,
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
