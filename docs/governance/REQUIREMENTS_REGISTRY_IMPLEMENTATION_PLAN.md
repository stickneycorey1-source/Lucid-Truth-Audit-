# Requirements Registry Foundation — Implementation Plan

**Status:** Proposed implementation plan; no runtime behavior changed by this document.
**Parent:** PR #16, tenant-scoped AI system inventory foundation.
**Design baseline:** PR #15, AI System Inventory and Requirements Registry design.

## 1. Delivery boundary

The next increment implements only the legal-requirement catalogue read model and tenant-scoped requirement-applicability records. It does not implement automated classification, control implementation, legal advice, conformity assessment, or a compliance verdict.

The catalogue is product-maintained and globally readable. Tenant applicability records are tenant-owned and always scoped by the authenticated tenant. Catalogue content and tenant decisions are separate data classes.

## 2. Catalogue model

Introduce immutable catalogue releases and requirement entries.

- A catalogue release has a stable release identifier, jurisdiction, legal instrument, source version, official source URI, publication date where known, effective-date metadata, release status, and a content digest.
- A requirement entry belongs to one release and carries a stable requirement key, legal citation (article/paragraph/annex/point), concise requirement summary, applicability conditions, relevant operator roles, effective-from/effective-to dates, and review status.
- Published releases and entries are immutable. Corrections or legal amendments create a new release; they do not rewrite a release already referenced by a tenant assessment.
- The initial implementation must not seed legal content until each entry has an official source reference, a pinned source version, and an explicit legal-review status. Unreviewed records must never be presented as current legal requirements.

The catalogue API is read-only in this increment. Publishing is a controlled repository release, not a tenant API operation.

## 3. Tenant applicability model

A tenant assessment binds one AI system version to one exact requirement entry and catalogue release.

Required properties:
- server-generated assessment identifier;
- tenant ID derived only from authenticated credentials;
- system and system-version identifiers;
- immutable requirement entry and catalogue-release identifiers;
- applicability: `applicable`, `not_applicable`, `undetermined`, or `pending_review`;
- rationale and missing-information notes;
- authenticated API-key principal attribution, explicitly not a verified human identity;
- creation timestamp and assessment sequence/version;
- optional supersedes reference and supersession reason.

A missing fact must not become `not_applicable`. A `not_applicable` decision requires a non-empty rationale. Because the current authentication system identifies API-key principals rather than natural persons, this increment must not claim independent human review or allow an API-key actor to masquerade as a named human reviewer. Approval workflow remains deferred until individual identity and reviewer authorization exist.

Assessments are append-only. A correction creates a new assessment that supersedes the prior one; it never overwrites the historical decision.

## 4. Database migration and compatibility

The existing governance database is schema version 2. The implementation must introduce schema version 3 with an explicit, transactional v2-to-v3 migration.

Migration requirements:
1. Inspect the existing schema and verify it is exactly the supported v2 shape before altering it.
2. Run all DDL and schema-version advancement in one SQLite transaction.
3. Preserve all existing AI systems, system versions, governance events, indexes, and immutability triggers.
4. Create catalogue and applicability tables, indexes, foreign keys, and append-only triggers.
5. Advance the version from 2 to 3 only after every operation succeeds.
6. On any failure, roll back without partial schema changes or version advancement.
7. Continue to initialize a genuinely empty database directly at the current schema.
8. Fail closed on duplicate, malformed, skipped, or newer schema-version metadata.
9. Never auto-downgrade or silently rebuild a database.

Tests must cover a populated v2 database, successful migration with preserved records, migration idempotency, injected DDL failure and rollback, unsupported versions, duplicate version rows, foreign-key integrity, and append-only enforcement.

The production database must not be migrated as part of this PR. Production enablement requires a separately reviewed backup and migration procedure and explicit release approval.

## 5. API boundary

Read-only catalogue:
- `GET /api/v1/governance/requirements` — bounded pagination and filters for jurisdiction, instrument, release, and review status.
- `GET /api/v1/governance/requirements/{requirement_id}` — one immutable catalogue entry and its source/release metadata.

Tenant applicability:
- `POST /api/v1/governance/systems/{system_id}/requirements` — append an assessment for a tenant-owned system version and catalogue entry.
- `GET /api/v1/governance/systems/{system_id}/requirements` — list only the authenticated tenant's assessments, with bounded pagination.
- `GET /api/v1/governance/requirement-assessments/{assessment_id}` — retrieve only when tenant ownership matches.

All request models forbid unknown fields. Tenant ID, actor ID, release digest, catalogue review status, and timestamps are server-managed. Foreign-tenant system IDs and assessment IDs must return non-disclosing not-found responses. A catalogue entry cannot be linked unless its release and entry exist and are published/reviewed according to the catalogue policy.

## 6. Evidence and audit semantics

This increment records applicability rationale, not proof that a requirement is satisfied. It does not create control implementation or test results. Evidence links are deferred until the evidence record ownership and digest-verification interfaces are reviewed.

Each assessment mutation must append a governance event in the same database transaction. The existing gateway audit-ledger mirror remains secondary and must not be represented as the authoritative atomic journal. Event actor attribution remains an API-key principal fingerprint.

## 7. Acceptance gates

- v2-to-v3 migration preserves all pre-existing governance data.
- Empty database initialization produces exactly one schema-version row.
- Unsupported or corrupt metadata fails closed without destructive repair.
- Catalogue releases and requirement entries cannot be updated or deleted through ordinary SQL operations.
- Tenant A cannot read or list Tenant B's applicability assessments.
- Tenant A cannot attach an assessment to Tenant B's system or a foreign system version.
- Every assessment pins the exact catalogue release and requirement entry.
- `not_applicable` without rationale is rejected.
- Missing/unknown facts can be recorded as `undetermined`.
- Supersession preserves the earlier assessment and requires a reason.
- Pagination is bounded and stable.
- CI, security tests, migration tests, and a code review pass before the PR is considered ready.

## 8. Explicit non-claims

This feature is an AI governance requirements register. It does not determine legal applicability automatically, provide a binding legal opinion, verify a natural person's approval, prove control operation, or make an AI system compliant with the EU AI Act or any other law.
