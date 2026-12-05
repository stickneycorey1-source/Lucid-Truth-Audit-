from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
from pathlib import Path

import pytest

from lta.governance_store import GovernanceStore
from scripts.publish_governance_catalogue_release import (
    CataloguePublicationError,
    publish_package,
)
from scripts.validate_governance_catalogue_release import (
    CatalogueValidationError,
    validate_package,
)


def _reviewed_package(tmp_path: Path, *, release_id: str = "release-test-1") -> Path:
    source = b"<article id='a1'>A pinned legal obligation.</article>"
    source_dir = tmp_path / "source"
    source_dir.mkdir(exist_ok=True)
    (source_dir / "source.html").write_bytes(source)
    start = source.index(b"A pinned")
    end = source.index(b"</article>")
    excerpt = source[start:end]
    review = {
        "status": "reviewed",
        "reviewer_id": "reviewer-123",
        "reviewed_at": "2026-12-04T12:00:00+00:00",
        "review_reference": "https://github.com/example/repo/pull/42",
        "rationale": "Compared against the authentic Official Journal text.",
    }
    manifest = {
        "schema_version": 1,
        "release": {
            "release_id": release_id,
            "jurisdiction": "EU",
            "legal_instrument": "Regulation (EU) 2024/1689",
            "source_version": "oj-2024-1689",
            "official_source_uri": "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
            "published_at": "2024-07-12",
            "effective_from": "2024-08-01",
            "effective_to": None,
            "release_status": "reviewed",
            "source_snapshot": "source/source.html",
            "source_sha256": hashlib.sha256(source).hexdigest(),
        },
        "requirements": [{
            "requirement_id": "REQ-1",
            "requirement_key": "REQ-1",
            "article": "9",
            "paragraph": "1",
            "annex": "",
            "point": "",
            "summary": "A concise reviewed summary.",
            "applicability_conditions": "Only when statutory scope is met.",
            "operator_roles": ["provider"],
            "effective_from": None,
            "effective_to": None,
            "review_status": "reviewed",
            "source_locator": "Article 9(1)",
            "source_start_byte": start,
            "source_end_byte": end,
            "source_excerpt_sha256": hashlib.sha256(excerpt).hexdigest(),
            "review": review,
        }],
    }
    manifest_path = tmp_path / "catalogue-manifest.json"
    manifest_path.write_text(json.dumps(manifest), encoding="utf-8")
    return manifest_path


@pytest.mark.parametrize(
    "source_uri",
    [
        "https://user@eur-lex.europa.eu/eli/reg/2024/1689/oj",
        "https://user:password@eur-lex.europa.eu/eli/reg/2024/1689/oj",
        "https://eur-lex.europa.eu:8443/eli/reg/2024/1689/oj",
        "https://eur-lex.europa.eu/not-a-legal-document",
        "https://eur-lex.europa.eu/eli/reg/2024/1689/oj/../../other",
        "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=not-celex",
        "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32024R1689&redirected=true",
    ],
)
def test_validator_rejects_noncanonical_or_unrecognized_official_source_uri(
    tmp_path: Path, source_uri: str
) -> None:
    manifest = _reviewed_package(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["release"]["official_source_uri"] = source_uri
    manifest.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(CatalogueValidationError, match="official_source_uri"):
        validate_package(manifest, require_publishable=True)


@pytest.mark.parametrize(
    "source_uri",
    [
        "https://eur-lex.europa.eu/eli/reg/2024/1689/oj",
        "https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng",
        "https://eur-lex.europa.eu/legal-content/EN/TXT/?uri=CELEX:32024R1689",
        "https://eur-lex.europa.eu:443/eli/reg/2024/1689/oj",
    ],
)
def test_validator_accepts_canonical_eur_lex_document_uris(
    tmp_path: Path, source_uri: str
) -> None:
    manifest = _reviewed_package(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["release"]["official_source_uri"] = source_uri
    manifest.write_text(json.dumps(data), encoding="utf-8")

    result = validate_package(manifest, require_publishable=True)
    assert result["publishable"] is True


def _database(tmp_path: Path) -> Path:
    path = tmp_path / "governance.db"
    GovernanceStore(str(path))
    return path


def _publish(db: Path, manifest: Path):
    return publish_package(
        db_path=db,
        manifest_path=manifest,
        approval_reference="https://github.com/example/repo/pull/42",
        confirm_approval_reviewed=True,
    )


def test_publication_persists_digest_requirements_and_full_provenance(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest_path = _reviewed_package(tmp_path)
    result = _publish(db, manifest_path)

    assert result["published"] is True
    assert result["idempotent"] is False
    with sqlite3.connect(db) as conn:
        release = conn.execute(
            "SELECT release_status, content_sha256 FROM governance_catalogue_releases "
            "WHERE release_id='release-test-1'"
        ).fetchone()
        requirement = conn.execute(
            "SELECT review_status, article, paragraph FROM governance_requirements "
            "WHERE requirement_id='REQ-1'"
        ).fetchone()
        event_row = conn.execute(
            "SELECT event_json FROM governance_events WHERE event_type=?",
            ("governance.catalogue.release.published",),
        ).fetchone()

    assert release == ("published", result["catalogue_sha256"])
    assert requirement == ("reviewed", "9", "1")
    event = json.loads(event_row[0])
    details = event["details"]
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert details["source_sha256"] == manifest["release"]["source_sha256"]
    source_bytes = (manifest_path.parent / manifest["release"]["source_snapshot"]).read_bytes()
    assert base64.b64decode(details["source_snapshot_base64"], validate=True) == source_bytes
    assert hashlib.sha256(base64.b64decode(details["source_snapshot_base64"])).hexdigest() == details["source_sha256"]
    assert details["manifest_json"] == json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    )
    assert details["approval_verification"] == (
        "operator_asserted_not_independently_authenticated"
    )


def test_publication_is_idempotent_for_exact_same_package(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    first = _publish(db, manifest)
    second = _publish(db, manifest)
    assert first["idempotent"] is False
    assert second["idempotent"] is True
    with sqlite3.connect(db) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM governance_catalogue_releases"
        ).fetchone()[0] == 1
        assert conn.execute(
            "SELECT COUNT(*) FROM governance_events "
            "WHERE event_type='governance.catalogue.release.published'"
        ).fetchone()[0] == 1


def test_existing_release_id_with_different_manifest_is_rejected(tmp_path: Path) -> None:
    db = _database(tmp_path)
    _publish(db, _reviewed_package(tmp_path))
    changed = _reviewed_package(tmp_path, release_id="release-test-1")
    data = json.loads(changed.read_text(encoding="utf-8"))
    data["requirements"][0]["summary"] = "Changed summary."
    changed.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(Exception, match="source excerpt|already exists"):
        _publish(db, changed)


def test_publication_requires_explicit_approval_confirmation(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    with pytest.raises(CataloguePublicationError, match="explicit confirmation"):
        publish_package(
            db_path=db,
            manifest_path=manifest,
            approval_reference="https://github.com/example/repo/pull/42",
            confirm_approval_reviewed=False,
        )


def test_publication_rejects_non_github_approval_reference(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    with pytest.raises(CataloguePublicationError, match="GitHub pull-request URL"):
        publish_package(
            db_path=db,
            manifest_path=manifest,
            approval_reference="https://example.com/approved",
            confirm_approval_reviewed=True,
        )


def test_publication_rejects_unreviewed_package_without_writes(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["release"]["release_status"] = "draft"
    manifest.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(Exception, match="release must be reviewed"):
        _publish(db, manifest)
    with sqlite3.connect(db) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM governance_catalogue_releases"
        ).fetchone()[0] == 0


def test_publication_rolls_back_catalogue_rows_if_event_append_fails(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)

    # Inject a deterministic write failure at the event INSERT boundary. Do not
    # add a temporary SQLite trigger: the publisher correctly rejects any
    # schema mutation, including test-only triggers, during preflight.
    import scripts.publish_governance_catalogue_release as publisher

    real_connect = publisher.sqlite3.connect

    class FailingEventConnection:
        def __init__(self, connection: sqlite3.Connection) -> None:
            self._connection = connection

        def __getattr__(self, name: str):
            return getattr(self._connection, name)

        def __enter__(self):
            self._connection.__enter__()
            return self

        def __exit__(self, exc_type, exc_value, traceback):
            return self._connection.__exit__(exc_type, exc_value, traceback)

        def execute(self, sql: str, parameters=()):
            if "INSERT INTO governance_events" in sql:
                raise sqlite3.IntegrityError("simulated event failure")
            return self._connection.execute(sql, parameters)

    def connect_with_event_failure(*args, **kwargs):
        connection = real_connect(*args, **kwargs)
        database = args[0] if args else kwargs.get("database")
        if kwargs.get("uri") or str(database) != str(db):
            return connection
        return FailingEventConnection(connection)

    monkeypatch.setattr(publisher.sqlite3, "connect", connect_with_event_failure)

    with pytest.raises(sqlite3.IntegrityError, match="simulated event failure"):
        _publish(db, manifest)
    with sqlite3.connect(db) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM governance_catalogue_releases"
        ).fetchone()[0] == 0
        assert conn.execute(
            "SELECT COUNT(*) FROM governance_requirements"
        ).fetchone()[0] == 0


def test_empty_database_is_rejected_without_initialization(tmp_path: Path) -> None:
    db = tmp_path / "empty.db"
    db.write_bytes(b"")
    manifest = _reviewed_package(tmp_path)
    with pytest.raises(CataloguePublicationError, match="existing initialized"):
        _publish(db, manifest)
    assert db.read_bytes() == b""


def test_replay_rejects_missing_publication_event(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _publish(db, manifest)
    with sqlite3.connect(db) as conn:
        trigger_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",
            ("governance_events_no_delete",),
        ).fetchone()[0]
        conn.execute("DROP TRIGGER governance_events_no_delete")
        conn.execute(
            "DELETE FROM governance_events WHERE event_type=?",
            ("governance.catalogue.release.published",),
        )
        conn.execute(trigger_sql)
    with pytest.raises(CataloguePublicationError, match="incomplete|inconsistent"):
        _publish(db, manifest)


def test_replay_rejects_duplicate_publication_events(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _publish(db, manifest)
    with sqlite3.connect(db) as conn:
        row = conn.execute(
            """SELECT tenant_id, actor_id, event_type, target_type, target_id,
                      occurred_at, event_json
               FROM governance_events
               WHERE event_type='governance.catalogue.release.published'"""
        ).fetchone()
        conn.execute(
            """INSERT INTO governance_events (
                event_id, tenant_id, actor_id, event_type, target_type,
                target_id, occurred_at, event_json
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
            ("duplicate-event-id", *row),
        )
    with pytest.raises(CataloguePublicationError, match="incomplete|inconsistent"):
        _publish(db, manifest)


def test_replay_rejects_requirement_rows_that_do_not_match_manifest(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _publish(db, manifest)
    with sqlite3.connect(db) as conn:
        trigger_sql = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",
            ("governance_requirements_no_update",),
        ).fetchone()[0]
        conn.execute("DROP TRIGGER governance_requirements_no_update")
        conn.execute(
            "UPDATE governance_requirements SET summary='tampered' WHERE requirement_id='REQ-1'"
        )
        conn.execute(trigger_sql)
    with pytest.raises(CataloguePublicationError, match="incomplete|inconsistent"):
        _publish(db, manifest)


@pytest.mark.parametrize(
    "approval_reference",
    [
        "https://secret@github.com/example/repo/pull/42",
        "https://user:password@github.com/example/repo/pull/42",
        "https://github.com:8443/example/repo/pull/42",
        "https://github.com:444/example/repo/pull/42",
    ],
)
def test_approval_reference_rejects_credentials_and_non_default_ports(
    tmp_path: Path, approval_reference: str
) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    with pytest.raises(CataloguePublicationError, match="without credentials or a non-default port"):
        publish_package(
            db_path=db,
            manifest_path=manifest,
            approval_reference=approval_reference,
            confirm_approval_reviewed=True,
        )


def test_approval_reference_accepts_only_canonical_github_authority(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    with pytest.raises(CataloguePublicationError, match="GitHub pull-request URL"):
        publish_package(
            db_path=db,
            manifest_path=manifest,
            approval_reference="https://github.com.evil.example/example/repo/pull/42",
            confirm_approval_reviewed=True,
        )


def test_schema_preflight_rejects_missing_v3_table(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TABLE governance_requirement_assessments")
    with pytest.raises(CataloguePublicationError, match="complete governance schema-v3 table set"):
        _publish(db, manifest)


def test_schema_preflight_rejects_missing_v3_column(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    with sqlite3.connect(db) as conn:
        conn.execute("ALTER TABLE ai_systems DROP COLUMN description")
    with pytest.raises(CataloguePublicationError, match="column contract for ai_systems"):
        _publish(db, manifest)



def test_schema_preflight_rejects_missing_required_index(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    with sqlite3.connect(db) as conn:
        conn.execute("DROP INDEX idx_governance_requirements_release")
    with pytest.raises(CataloguePublicationError, match="missing or invalid schema-v3 index"):
        _publish(db, manifest)



def _rewrite_table_sql(db: Path, table: str, old: str, new: str) -> None:
    with sqlite3.connect(db) as conn:
        row = conn.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' AND name=?", (table,)
        ).fetchone()
        assert row is not None and row[0]
        rewritten = row[0].replace(old, new, 1)
        assert rewritten != row[0], f"expected schema fragment not found in {table}"
        conn.execute("PRAGMA writable_schema=ON")
        conn.execute(
            "UPDATE sqlite_master SET sql=? WHERE type='table' AND name=?",
            (rewritten, table),
        )
        conn.execute("PRAGMA schema_version=999")
        conn.execute("PRAGMA writable_schema=OFF")

def test_schema_preflight_rejects_wrong_foreign_key_target(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _rewrite_table_sql(
        db, "governance_requirements",
        "governance_catalogue_releases(release_id)",
        "missing_catalogue_releases(release_id)",
    )
    with pytest.raises(CataloguePublicationError, match="foreign-key contract"):
        _publish(db, manifest)


def test_schema_preflight_rejects_wrong_column_type(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _rewrite_table_sql(
        db, "ai_systems", "system_id TEXT PRIMARY KEY", "system_id BLOB PRIMARY KEY"
    )
    with pytest.raises(CataloguePublicationError, match="column metadata"):
        _publish(db, manifest)


def test_schema_preflight_rejects_missing_check_constraint(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _rewrite_table_sql(
        db, "ai_systems", "record_version >= 1", "record_version >= 0"
    )
    with pytest.raises(CataloguePublicationError, match="CHECK constraint"):
        _publish(db, manifest)


def test_schema_preflight_rejects_missing_unique_constraint(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _rewrite_table_sql(
        db, "ai_systems", "UNIQUE (tenant_id, system_id)", "UNIQUE (tenant_id, name)"
    )
    with pytest.raises(CataloguePublicationError, match="UNIQUE constraint"):
        _publish(db, manifest)



def test_schema_preflight_rejects_permissive_check_mutation(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _rewrite_table_sql(
        db, "ai_systems", "record_version >= 1",
        "record_version >= 1 OR 1=1",
    )
    with pytest.raises(CataloguePublicationError, match="DDL does not exactly match"):
        _publish(db, manifest)


def test_schema_preflight_rejects_unexpected_unique_constraint(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    _rewrite_table_sql(
        db, "ai_systems", "UNIQUE (tenant_id, system_id)",
        "UNIQUE (tenant_id, system_id), UNIQUE (tenant_id, name)",
    )
    with pytest.raises(CataloguePublicationError, match="DDL does not exactly match"):
        _publish(db, manifest)


def test_schema_preflight_rejects_reordered_composite_foreign_key(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    # Add a supporting reversed unique key, then reverse the composite FK pair.
    # The mutated schema remains structurally valid, but is not the app contract.
    _rewrite_table_sql(
        db, "ai_systems", "UNIQUE (tenant_id, system_id)",
        "UNIQUE (tenant_id, system_id), UNIQUE (system_id, tenant_id)",
    )
    _rewrite_table_sql(
        db, "ai_system_versions",
        "FOREIGN KEY (tenant_id, system_id)\n                            REFERENCES ai_systems(tenant_id, system_id)",
        "FOREIGN KEY (system_id, tenant_id)\n                            REFERENCES ai_systems(system_id, tenant_id)",
    )
    with pytest.raises(CataloguePublicationError, match="DDL does not exactly match"):
        _publish(db, manifest)


def test_schema_preflight_rejects_same_name_noop_trigger(tmp_path: Path) -> None:
    db = _database(tmp_path)
    manifest = _reviewed_package(tmp_path)
    with sqlite3.connect(db) as conn:
        conn.execute("DROP TRIGGER governance_requirements_no_update")
        conn.execute(
            """
            CREATE TRIGGER governance_requirements_no_update
            BEFORE UPDATE ON governance_requirements
            BEGIN
                SELECT 1;
            END
            """
        )
    with pytest.raises(CataloguePublicationError, match="invalid append-only trigger definition"):
        _publish(db, manifest)
