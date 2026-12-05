from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest

from scripts.validate_governance_catalogue_release import (
    CatalogueValidationError,
    validate_package,
)


def _package(tmp_path: Path, *, reviewed: bool = False) -> Path:
    source = (
        b"<article id='art-9'>Risk management system shall be established.</article>"
    )
    source_dir = tmp_path / "source"
    source_dir.mkdir()
    (source_dir / "eur-lex.html").write_bytes(source)
    start = source.index(b"Risk management")
    end = source.index(b"</article>")
    status = "reviewed" if reviewed else "unreviewed"
    review = {
        "status": status,
        "reviewer_id": "reviewer@example.invalid" if reviewed else "",
        "reviewed_at": "2026-12-04T12:00:00+00:00" if reviewed else "",
        "review_reference": "https://github.com/example/repo/pull/42" if reviewed else "",
        "rationale": "Compared against the cited official text." if reviewed else "",
    }
    manifest = {
        "schema_version": 1,
        "release": {
            "release_id": "eu-ai-act-2026-07-27-en",
            "jurisdiction": "EU",
            "legal_instrument": "Regulation (EU) 2024/1689",
            "source_version": "consolidated-2026-07-27",
            "official_source_uri": "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-07-27/eng",
            "published_at": "2026-07-27",
            "effective_from": "2026-07-27",
            "effective_to": None,
            "release_status": "reviewed" if reviewed else "draft",
            "source_snapshot": "source/eur-lex.html",
            "source_sha256": hashlib.sha256(source).hexdigest(),
        },
        "requirements": [{
            "requirement_id": "EU-AIA-ART-09-P1",
            "requirement_key": "EU-AIA-ART-09-P1",
            "article": "9",
            "paragraph": "1",
            "annex": "",
            "point": "",
            "summary": "Establish a risk management system.",
            "applicability_conditions": "Only where the relevant statutory scope and role apply.",
            "operator_roles": ["provider"],
            "effective_from": None,
            "effective_to": None,
            "review_status": status,
            "source_locator": "Article 9(1), first sentence",
            "source_start_byte": start,
            "source_end_byte": end,
            "source_excerpt_sha256": hashlib.sha256(source[start:end]).hexdigest(),
            "review": review,
        }],
    }
    path = tmp_path / "catalogue-manifest.json"
    path.write_text(json.dumps(manifest), encoding="utf-8")
    return path


def test_valid_draft_package_verifies_source_and_excerpt_hashes(tmp_path: Path) -> None:
    result = validate_package(_package(tmp_path))
    assert result["requirement_count"] == 1
    assert result["publishable"] is False


def test_source_tampering_is_rejected(tmp_path: Path) -> None:
    manifest = _package(tmp_path)
    source = tmp_path / "source" / "eur-lex.html"
    source.write_bytes(source.read_bytes() + b" tampered")
    with pytest.raises(CatalogueValidationError, match="source snapshot SHA-256 mismatch"):
        validate_package(manifest)


def test_excerpt_tampering_is_rejected_even_when_source_digest_updated(tmp_path: Path) -> None:
    manifest_path = _package(tmp_path)
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    source = (tmp_path / "source" / "eur-lex.html").read_bytes()
    data["release"]["source_sha256"] = hashlib.sha256(source).hexdigest()
    data["requirements"][0]["source_excerpt_sha256"] = "0" * 64
    manifest_path.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CatalogueValidationError, match="source excerpt SHA-256 mismatch"):
        validate_package(manifest_path)


def test_publishable_package_requires_explicit_review_metadata(tmp_path: Path) -> None:
    with pytest.raises(CatalogueValidationError, match="release must be reviewed"):
        validate_package(_package(tmp_path), require_publishable=True)


def test_reviewed_package_passes_structural_publication_gate(tmp_path: Path) -> None:
    result = validate_package(_package(tmp_path, reviewed=True), require_publishable=True)
    assert result["publishable"] is True


def test_source_path_traversal_is_rejected(tmp_path: Path) -> None:
    manifest = _package(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["release"]["source_snapshot"] = "../outside.html"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CatalogueValidationError, match="safe relative path"):
        validate_package(manifest)


def test_unknown_manifest_fields_are_rejected(tmp_path: Path) -> None:
    manifest = _package(tmp_path)
    data = json.loads(manifest.read_text(encoding="utf-8"))
    data["release"]["reviewer_name"] = "caller-supplied"
    manifest.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(CatalogueValidationError, match="unknown keys"):
        validate_package(manifest)


def test_official_journal_eli_uri_is_accepted(tmp_path: Path) -> None:
    manifest_path = _package(tmp_path)
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["release"]["official_source_uri"] = (
        "https://eur-lex.europa.eu/eli/reg/2024/1689/oj/eng"
    )
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    result = validate_package(manifest_path)
    assert result["requirement_count"] == 1


def test_malformed_dated_eli_uri_is_rejected(tmp_path: Path) -> None:
    manifest_path = _package(tmp_path)
    data = json.loads(manifest_path.read_text(encoding="utf-8"))
    data["release"]["official_source_uri"] = (
        "https://eur-lex.europa.eu/eli/reg/2024/1689/2026-13-40/eng"
    )
    manifest_path.write_text(json.dumps(data), encoding="utf-8")

    with pytest.raises(CatalogueValidationError, match="recognized EUR-Lex ELI"):
        validate_package(manifest_path)
