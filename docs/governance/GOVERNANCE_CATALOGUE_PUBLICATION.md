# Controlled governance catalogue publication

## Purpose and boundary

The offline publisher imports one validated, reviewed release package into an
existing governance SQLite schema-v3 database. It is a release-maintainer
operation, not a tenant API operation. It does not fetch legal sources, extract
legal obligations, decide applicability, or provide a legal conclusion.

The command performs the package validation again immediately before writing.
It requires a reviewed release and reviewed metadata for every requirement.
It inserts the release, all requirements, and one immutable publication event in
a single SQLite transaction. A failure at any point rolls back all catalogue
rows and the event.

## Preconditions

Before running publication, the operator must:

1. Preserve the exact source snapshot and manifest as a reviewed, version-
   controlled release artifact. Do not edit a package after review.
2. Verify the source snapshot is the intended official legal artifact and that
   legal review was performed against the authentic Official Journal text.
3. Independently inspect the actual GitHub pull-request review state and confirm
   an authorized approval under the repository's branch-protection and
   CODEOWNERS policy. A URL or reviewer string in the manifest is not proof.
4. Confirm the target database is the intended governance database, is backed
   up, and is schema version 3. The publisher refuses to create a new database
   or migrate a database.
5. Retain the original source package as a separately managed release artifact
   for operational convenience and independent review. The publication event
   also stores the exact source snapshot bytes as base64, alongside the source
   digest, relative path, canonical manifest, and approval reference. This
   makes the event self-contained for source-byte recovery, but increases
   database and event-journal size in proportion to the source snapshot.

## Command

From the repository root:

```bash
python -m scripts.publish_governance_catalogue_release \
  --db /path/to/lta_governance.db \
  --manifest data/governance/<release-id>/catalogue-manifest.json \
  --approval-reference https://github.com/<owner>/<repo>/pull/<number> \
  --confirm-approval-reviewed
```

The confirmation flag is an explicit operator attestation that the actual
authorized GitHub approval state was checked. The publisher validates only the
shape of the supplied GitHub pull-request URL; it does not call GitHub, verify
the approval, authenticate the reviewer, or establish legal competence.
The resulting event therefore labels approval verification as
`operator_asserted_not_independently_authenticated`. The event actor is the
fixed process identity `offline-catalogue-publisher`, not a verified person.

## Integrity and idempotency

- The release `content_sha256` stores the canonical manifest SHA-256.
- The append-only publication event stores the canonical manifest itself,
  source snapshot SHA-256, relative source path, exact source snapshot bytes
  encoded as base64, requirement count, and operator-supplied approval
  reference. The manifest includes per-requirement source locators, byte
  offsets, excerpt digests, and review metadata.
- The source bytes are captured after package validation and checked against
  the validator's source digest before the publication transaction begins.
  Those captured bytes, rather than a later read of the external path, are
  persisted in the event.
- The release and all requirement rows are inserted in the same transaction as
  the publication event. Partial publication is not accepted.
- Re-running the exact same package is idempotent only when the published
  release digest, complete requirement-row set, and prior publication event
  match exactly, including the retained source bytes and metadata.
- Reusing a release ID with different content, an incomplete publication event,
  or a non-published prior state fails closed. Corrections require a new release
  ID; published catalogue rows are immutable.
- The existing catalogue API continues to expose only published releases and
  reviewed requirements.

A digest proves identity relative to the bytes hashed; it does not prove legal
authority, completeness, currency, interpretation, or correctness. The event
journal uses SQLite append-only triggers and is not cryptographic tamper evidence
against an operator able to alter the database file or schema. The retained
source bytes support later recovery and re-hashing, but do not replace
independent legal-source verification.

## Verification

The publication tests cover successful import, exact-manifest provenance
retention, idempotent replay, release-ID collision, approval confirmation,
rejection of unreviewed packages, and transaction rollback when event append
fails. These tests do not constitute a production migration, backup exercise,
legal review, or approval-authentication mechanism.
```