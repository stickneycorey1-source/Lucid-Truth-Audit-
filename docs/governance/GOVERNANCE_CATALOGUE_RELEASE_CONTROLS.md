# Governance Catalogue Release Controls

## Purpose and status

This document defines the controlled release path for legal catalogue content.
It is an engineering control specification, not a legal opinion or a statement
that any catalogue entry has been legally reviewed. The validator checks package
integrity and the presence of review metadata; it does not authenticate a
reviewer's identity or independently prove that a GitHub review occurred.

The first candidate source family is the EU Artificial Intelligence Act:
Regulation (EU) 2024/1689, as amended by Regulation (EU) 2026/1744. The current
EUR-Lex consolidated text identified for this release baseline is dated
27 July 2026. EUR-Lex expressly describes the consolidated text as a
documentation tool without legal effect; the authentic legal acts are the
relevant Official Journal publications. Therefore the consolidated text is a
navigation and cross-check source, not a replacement for the Official Journal
text of the basic act and each amendment.

## Release package layout

A release package is source-controlled and reviewed in a pull request:

```text
data/governance/<release-id>/
  catalogue-manifest.json
  source/
    <immutable-source-snapshot>
```

The manifest has schema version 1 and contains:
- release identity, jurisdiction, legal instrument, exact source version and
  official EUR-Lex URI;
- a relative path to the exact downloaded source snapshot and its SHA-256;
- each requirement's stable identifier, legal locator, authored summary,
  applicability conditions, operator roles, source byte offsets and SHA-256
  of the exact source excerpt;
- review status and review provenance fields.

The validator rejects path traversal, non-EUR-Lex source URIs, malformed
SHA-256 values, source or excerpt digest mismatches, duplicate identifiers,
unknown fields, invalid review timestamps, and incomplete review metadata.

## Review and publication gates

1. **Source capture:** capture the official source artifact from EUR-Lex. Preserve
   the original bytes unchanged. Record the source URI, CELEX/ELI identifier,
   language, version/consolidation date, retrieval date, and SHA-256.
2. **Requirement extraction:** author one entry per legally meaningful
   obligation or prohibition. Preserve exact article/paragraph/annex/point
   locators. Anchor each entry to a byte range in the stored source artifact.
   The summary is authored explanatory text and must not be presented as a
   verbatim statutory quotation.
3. **Legal review:** a qualified reviewer compares the entry with the authentic
   Official Journal text, checks amendments, scope, defined terms, exceptions,
   actor role, application date and cross-references, and records a reasoned
   review decision. An unreviewed or undetermined item is not publishable.
4. **Independent repository review:** the release pull request must receive
   approval from an authorized reviewer under repository branch-protection and
   CODEOWNERS policy. The review reference and reviewer identifier are retained
   in the manifest. A string in the manifest alone is not proof of GitHub
   approval; release maintainers must verify the actual PR review state.
5. **Offline package validation:** run
   `python -m scripts.validate_governance_catalogue_release <manifest>`.
   Before publication, also run with `--require-publishable`.
6. **Publication:** only a reviewed package may be converted into a published
   catalogue release. Publication is a separate controlled operation and must
   preserve the package digest and source digest. Do not expose draft or
   unreviewed entries through the public catalogue API.
7. **Amendment:** never edit a published package in place. Create a new release
   for a changed source version; retain the earlier release and assessment
   references.

## Review metadata semantics

`reviewer_id`, `reviewed_at`, `review_reference`, and `rationale` are
provenance claims recorded in a reviewed repository artifact. The current
validator checks that these fields are present and structurally valid. It does
not authenticate the person, inspect GitHub review approvals, or establish
legal competence. Those checks remain a release-maintainer responsibility
until LTA has a separately authenticated reviewer identity and approval system.

## Digest semantics

- `source_sha256` hashes the exact source snapshot bytes.
- `source_excerpt_sha256` hashes the exact byte range referenced by one
  requirement entry.
- `catalogue_sha256` is computed over the canonical UTF-8 JSON manifest using
  sorted keys and compact separators. It binds the authored entries and their
  provenance metadata to the release package.
- A digest establishes byte identity relative to the bytes hashed. It does not
  establish that the source is legally authoritative, current, complete, or
  correctly interpreted.

## Initial EU AI Act source baseline

- Basic act: Regulation (EU) 2024/1689, Official Journal L 2024/1689,
  12 July 2024.
- Amending act: Regulation (EU) 2026/1744, Official Journal L 2026/1744,
  24 July 2026.
- EUR-Lex consolidated text reference: CELEX 02024R1689-20260727,
  English, consolidation date 27 July 2026.
- Authenticity caveat: consult the relevant Official Journal versions for legal
  review. Do not infer a legal obligation solely from a consolidated display,
  explanatory summary, sector label, or LTA-generated classification.

No production catalogue has been seeded or published by this specification.
No legal review or publication is claimed to have occurred.
