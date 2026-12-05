#!/usr/bin/env python3
"""Validate a source-pinned, review-attributed governance catalogue package.

This validator is intentionally offline. It verifies source bytes, excerpt anchors,
manifest structure, and the presence of review metadata. It does not authenticate
a reviewer or independently verify a GitHub pull-request approval.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse


_HEX_256 = re.compile(r"^[0-9a-f]{64}$")
_RELEASE_KEYS = {
    "release_id", "jurisdiction", "legal_instrument", "source_version",
    "official_source_uri", "published_at", "effective_from", "effective_to",
    "release_status", "source_snapshot", "source_sha256",
}
_REQUIREMENT_KEYS = {
    "requirement_id", "requirement_key", "article", "paragraph", "annex",
    "point", "summary", "applicability_conditions", "operator_roles",
    "effective_from", "effective_to", "review_status", "source_locator",
    "source_start_byte", "source_end_byte", "source_excerpt_sha256", "review",
}
_REVIEW_KEYS = {
    "status", "reviewer_id", "reviewed_at", "review_reference", "rationale",
}


class CatalogueValidationError(ValueError):
    """Raised when a catalogue package cannot be safely validated."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise CatalogueValidationError(message)


def _nonempty(value: Any, field: str, limit: int = 4000) -> str:
    _require(isinstance(value, str), f"{field} must be a string")
    cleaned = value.strip()
    _require(bool(cleaned), f"{field} must not be empty")
    _require(len(cleaned) <= limit, f"{field} exceeds {limit} characters")
    return cleaned


def _digest(value: Any, field: str) -> str:
    _require(isinstance(value, str) and _HEX_256.fullmatch(value),
             f"{field} must be a lowercase SHA-256 hex digest")
    return value


def _timestamp(value: Any, field: str) -> None:
    _require(isinstance(value, str) and bool(value.strip()),
             f"{field} must be an ISO 8601 timestamp")
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError as exc:
        raise CatalogueValidationError(
            f"{field} must be an ISO 8601 timestamp"
        ) from exc
    _require(parsed.tzinfo is not None and parsed.utcoffset() is not None,
             f"{field} must include a timezone offset")


def _exact_keys(value: dict[str, Any], expected: set[str], field: str) -> None:
    missing = expected - set(value)
    extra = set(value) - expected
    _require(not missing, f"{field} missing keys: {', '.join(sorted(missing))}")
    _require(not extra, f"{field} has unknown keys: {', '.join(sorted(extra))}")


def _validate_official_source_uri(source_uri: str) -> None:
    try:
        parsed_uri = urlparse(source_uri)
        port = parsed_uri.port
    except ValueError as exc:
        raise CatalogueValidationError("official_source_uri is malformed") from exc

    _require(
        parsed_uri.scheme == "https"
        and parsed_uri.hostname == "eur-lex.europa.eu"
        and parsed_uri.username is None
        and parsed_uri.password is None
        and port in (None, 443),
        "official_source_uri must use the canonical HTTPS EUR-Lex authority "
        "without credentials or a non-default port",
    )

    # Accept canonical ELI document identifiers and EUR-Lex CELEX document
    # views only. Reject arbitrary paths, traversal segments, and unrelated
    # query parameters so metadata cannot masquerade as an official citation.
    eli_path = re.fullmatch(
        r"/eli/[a-z-]+/[0-9]{4}/[0-9]+/(?:oj(?:/[a-z]{3})?|([0-9]{4}-[0-9]{2}-[0-9]{2})/[a-z]{3})/?",
        parsed_uri.path,
    )
    if eli_path and eli_path.group(1):
        try:
            datetime.strptime(eli_path.group(1), "%Y-%m-%d")
        except ValueError as exc:
            raise CatalogueValidationError(
                "official_source_uri ELI version date must be a valid YYYY-MM-DD date"
            ) from exc
    celex_path = re.fullmatch(
        r"/legal-content/[A-Z]{2}/(?:TXT|HTML|ALL)(?:/HTML)?/?",
        parsed_uri.path,
    )
    if eli_path:
        _require(not parsed_uri.query and not parsed_uri.fragment,
                 "official_source_uri ELI reference must not include a query or fragment")
        return

    if celex_path:
        try:
            query = parse_qs(parsed_uri.query, keep_blank_values=True, strict_parsing=True)
        except ValueError as exc:
            raise CatalogueValidationError(
                "official_source_uri CELEX query is malformed"
            ) from exc
        _require(
            set(query) == {"uri"}
            and len(query["uri"]) == 1
            and re.fullmatch(r"CELEX:[0-9A-Z]{4,}", query["uri"][0]) is not None
            and not parsed_uri.fragment,
            "official_source_uri CELEX reference must contain one valid CELEX uri parameter",
        )
        return

    raise CatalogueValidationError(
        "official_source_uri must use a recognized EUR-Lex ELI or CELEX document path"
    )


def validate_package(manifest_path: Path, *, require_publishable: bool = False) -> dict[str, Any]:
    manifest_path = manifest_path.resolve()
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, json.JSONDecodeError) as exc:
        raise CatalogueValidationError(f"cannot read manifest: {exc}") from exc

    _require(isinstance(manifest, dict), "manifest must be a JSON object")
    _exact_keys(manifest, {"schema_version", "release", "requirements"}, "manifest")
    _require(
        type(manifest["schema_version"]) is int and manifest["schema_version"] == 1,
        "unsupported manifest schema_version",
    )

    release = manifest["release"]
    _require(isinstance(release, dict), "release must be an object")
    _exact_keys(release, _RELEASE_KEYS, "release")
    for field in ("release_id", "jurisdiction", "legal_instrument", "source_version"):
        _nonempty(release[field], f"release.{field}", 200)
    source_uri = _nonempty(release["official_source_uri"], "release.official_source_uri", 2000)
    _validate_official_source_uri(source_uri)
    _require(
        isinstance(release["release_status"], str)
        and release["release_status"] in {"draft", "reviewed"},
        "release_status must be draft or reviewed; publication is a separate operation",
    )

    source_rel = Path(_nonempty(release["source_snapshot"], "release.source_snapshot", 500))
    _require(not source_rel.is_absolute() and ".." not in source_rel.parts,
             "source_snapshot must be a safe relative path")
    source_path = (manifest_path.parent / source_rel).resolve()
    _require(source_path.is_relative_to(manifest_path.parent),
             "source_snapshot escapes the package directory")
    try:
        source_bytes = source_path.read_bytes()
    except OSError as exc:
        raise CatalogueValidationError(f"cannot read source snapshot: {exc}") from exc
    source_sha256 = hashlib.sha256(source_bytes).hexdigest()
    _require(source_sha256 == _digest(release["source_sha256"], "release.source_sha256"),
             "source snapshot SHA-256 mismatch")

    requirements = manifest["requirements"]
    _require(isinstance(requirements, list), "requirements must be an array")
    _require(bool(requirements) or not require_publishable,
             "a publishable release must contain at least one requirement")
    seen_ids: set[str] = set()
    seen_keys: set[str] = set()
    for index, item in enumerate(requirements):
        field = f"requirements[{index}]"
        _require(isinstance(item, dict), f"{field} must be an object")
        _exact_keys(item, _REQUIREMENT_KEYS, field)
        requirement_id = _nonempty(item["requirement_id"], f"{field}.requirement_id", 128)
        requirement_key = _nonempty(item["requirement_key"], f"{field}.requirement_key", 160)
        _require(requirement_id not in seen_ids, f"duplicate requirement_id: {requirement_id}")
        _require(requirement_key not in seen_keys, f"duplicate requirement_key: {requirement_key}")
        seen_ids.add(requirement_id)
        seen_keys.add(requirement_key)

        for name in ("summary", "applicability_conditions", "source_locator"):
            _nonempty(item[name], f"{field}.{name}")
        _require(any(str(item.get(name, "")).strip() for name in ("article", "annex")),
                 f"{field} must identify an article or annex")
        roles = item["operator_roles"]
        _require(isinstance(roles, list) and all(
            isinstance(role, str) and role.strip() for role in roles
        ), f"{field}.operator_roles must be an array of non-empty strings")

        start, end = item["source_start_byte"], item["source_end_byte"]
        _require(type(start) is int and type(end) is int and 0 <= start < end <= len(source_bytes),
                 f"{field} has invalid source byte offsets")
        excerpt_digest = hashlib.sha256(source_bytes[start:end]).hexdigest()
        _require(excerpt_digest == _digest(
            item["source_excerpt_sha256"], f"{field}.source_excerpt_sha256"
        ), f"{field} source excerpt SHA-256 mismatch")

        _require(
            isinstance(item["review_status"], str)
            and item["review_status"] in {"unreviewed", "reviewed"},
            f"{field}.review_status must be unreviewed or reviewed",
        )
        review = item["review"]
        _require(isinstance(review, dict), f"{field}.review must be an object")
        _exact_keys(review, _REVIEW_KEYS, f"{field}.review")
        _require(review["status"] == item["review_status"],
                 f"{field} review status fields do not match")
        if item["review_status"] == "reviewed":
            _nonempty(review["reviewer_id"], f"{field}.review.reviewer_id", 200)
            _timestamp(review["reviewed_at"], f"{field}.review.reviewed_at")
            reference = _nonempty(review["review_reference"], f"{field}.review.review_reference", 2000)
            _require(reference.startswith("https://github.com/"),
                     f"{field}.review.review_reference must identify a GitHub review record")
            _nonempty(review["rationale"], f"{field}.review.rationale")

    if require_publishable:
        _require(release["release_status"] == "reviewed",
                 "release must be reviewed before publication")
        _require(all(item["review_status"] == "reviewed" for item in requirements),
                 "every requirement must be reviewed before publication")

    canonical = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return {
        "release_id": release["release_id"],
        "source_sha256": source_sha256,
        "catalogue_sha256": hashlib.sha256(canonical).hexdigest(),
        "requirement_count": len(requirements),
        "publishable": bool(require_publishable),
    }


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("manifest", type=Path)
    parser.add_argument(
        "--require-publishable", action="store_true",
        help="require reviewed release and complete per-entry review metadata",
    )
    args = parser.parse_args()
    try:
        result = validate_package(args.manifest, require_publishable=args.require_publishable)
    except CatalogueValidationError as exc:
        print(json.dumps({"valid": False, "error": str(exc)}, sort_keys=True), file=sys.stderr)
        return 2
    print(json.dumps({"valid": True, **result}, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
