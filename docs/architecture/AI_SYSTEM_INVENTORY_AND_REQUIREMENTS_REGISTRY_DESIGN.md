# AI System Inventory and Requirements Registry — Design

**Status:** Proposed design; implementation not included  
**Baseline:** LTA `main` at `01531a5415d44da753fcdc6ad8876546e14d828e`  
**Related:** `docs/compliance/EU_AI_ACT_GOVERNANCE_MAPPING.md` (PR #14; draft)  
**Purpose:** Define a tenant-isolated, versioned governance data model before adding API routes or persistence migrations.

> This design is a product engineering proposal, not legal advice or a legal classification engine. The system must preserve accountable human decisions and the legal source/version used. It must not silently determine that an AI system is compliant or high-risk solely from a sector label.

## 1. Design objectives

1. Maintain an inventory of AI systems and material versions in each tenant.
2. Record intended purpose, deployment context, operator roles and classification rationale.
3. Maintain a versioned catalogue of legal requirements and control definitions.
4. Link each system to applicable requirements, implemented controls, tests and evidence records.
5. Preserve decision history and prevent silent overwrites of classification or applicability decisions.
6. Support exportable, tamper-evident evidence while minimizing personal and confidential data.
7. Keep legal applicability, control implementation and test outcome as separate dimensions.

## 2. Non-goals

- Automatically provide a binding legal opinion or final high-risk classification.
- Declare a system compliant, certified or conformity-assessed.
- Replace a provider's quality-management system, deployer's FRIA, human oversight or legal review.
- Store raw prompts, model outputs, training datasets or personal data merely to populate governance records.
- Treat a control's existence as proof that the control operated effectively.
- Make PR #13 signed evaluator receipts a prerequisite; that work remains separate and pending until merged.

## 3. Core entities

All tenant-owned records must include a non-null `tenant_id`. Every read, update, delete and relationship lookup must be scoped by the authenticated tenant. Client-supplied tenant IDs must never override the authenticated tenant context.

### 3.1 AI system

Logical record representing one AI system within a defined intended purpose and deployment context.

Required fields:
- `system_id`: server-generated opaque identifier.
- `tenant_id`: derived from authenticated principal.
- `name`: tenant-facing system name.
- `description`: concise description; prohibit secrets and unnecessary personal data.
- `intended_purpose`: specific intended purpose, not a generic sector label.
- `deployment_context`: where/how the system is used and who interacts with it.
- `lifecycle_status`: `draft | active | suspended | retired`.
- `provider_operator_id` and `deployer_operator_id`: references to organisation/operator records where known.
- `created_at`, `updated_at`, `created_by`, `updated_by`.
- `record_version`: monotonic optimistic-concurrency version.

### 3.2 System version

A material model, software, configuration or intended-purpose revision. Never overwrite a previously assessed version in place.

Fields:
- `system_version_id`, `system_id`, `tenant_id`.
- `version_label`, `model_provider`, `model_name`, `model_version` (optional).
- `application_version`, `configuration_digest` (optional).
- `valid_from`, `valid_to` (optional).
- `change_summary`, `change_reason`.
- `created_at`, `created_by`, `record_version`.

A material change to intended purpose, model capability, affected persons, deployment context or control configuration should create a new system version and trigger reassessment rather than rewriting old evidence.

### 3.3 Operator role assignment

Record the organisation's role for this system and period:
- `operator_id`, `tenant_id`, `system_id`, optional `system_version_id`.
- `role`: `provider | deployer | importer | distributor | product_manufacturer | authorised_representative | other`.
- `organisation_name`, `jurisdiction`, `valid_from`, `valid_to`.
- `basis`, `review_status`, `reviewed_by`, `reviewed_at`.

Roles are contextual and may differ between systems and versions. Do not infer legal role from a customer's account type.

### 3.4 Classification assessment

Store a reviewable assessment, not a single mutable boolean.

Fields:
- `assessment_id`, `tenant_id`, `system_id`, `system_version_id`.
- `legal_instrument`, `legal_text_version`, `source_uri`, `source_retrieved_at`.
- `intended_purpose_snapshot`, `deployment_context_snapshot`.
- `annex_iii_use_cases`: zero or more selected use-case references with written rationale.
- `article_6_product_safety_route`: `yes | no | undetermined | not_assessed`.
- `article_6_annex_iii_route`: `yes | no | undetermined | not_assessed`.
- `profiling_natural_persons`: `yes | no | undetermined | not_assessed`.
- `exception_claimed`: `yes | no | undetermined | not_assessed`, with exact legal basis and facts.
- `classification_outcome`: `prohibited_practice_concern | high_risk | transparency_duties | other_specific_duties | not_high_risk_on_assessed_facts | undetermined`.
- `rationale`, `assumptions`, `counterarguments`, `missing_information`.
- `decision_status`: `draft | awaiting_review | approved | rejected | superseded`.
- `reviewer_id`, `reviewed_at`, `next_review_at`.
- `created_at`, `created_by`, `record_version`.

The data model must allow multiple legal regimes and concurrent concerns. A single `classification_outcome` is a user-facing summary only; it must not suppress Article 5 or Article 50 analysis where high-risk status is not established. `undetermined` is a first-class result, not a failure state.

### 3.5 Requirement catalogue

Global, versioned catalogue of legal obligations. It is not tenant-authored and must be maintained through controlled releases.

Fields:
- `requirement_id`: stable identifier, e.g. `EU-AIA-2024-1689-ART-09-P1`.
- `legal_instrument`, `jurisdiction`, `article`, `paragraph`, `annex`, `point`.
- `official_source_uri`, `source_version`, `source_published_at`.
- `effective_from`, `effective_to` (nullable).
- `requirement_text_summary`, `applicability_conditions`, `operator_roles`.
- `legal_review_status`: `unreviewed | reviewed | superseded`.
- `reviewed_by`, `reviewed_at`, `change_note`.

Use stable identifiers and immutable versions. Corrections or legal amendments create a new catalogue version; never mutate an already-used legal source snapshot without a traceable revision.

### 3.6 Control catalogue

A control describes a technical or organisational measure, independent of whether it is implemented for a given tenant.

Fields:
- `control_id`, `control_version`, `name`, `description`, `control_type`: `technical | organisational | human | supplier | mixed`.
- `control_owner_role`, `implementation_guidance`.
- `expected_evidence_types`, `test_method`, `known_limitations`.
- `lifecycle_status`: `draft | active | deprecated`.

A control may map to multiple requirements; a requirement may need multiple controls. Maintain the mapping as a many-to-many relationship with rationale and applicability conditions.

### 3.7 System requirement assessment

Tenant-specific application of a requirement to one system version.

Fields:
- `assessment_id`, `tenant_id`, `system_id`, `system_version_id`, `requirement_id`, `requirement_version`.
- `applicability`: `applicable | not_applicable | undetermined | pending_review`.
- `applicability_rationale`, `legal_basis`, `review_status`.
- `accountable_owner`, `reviewer_id`, `reviewed_at`, `next_review_at`.
- `created_at`, `created_by`, `record_version`.

A `not_applicable` result requires a rationale and reviewer. Never infer not-applicable from missing data.

### 3.8 Control implementation and evidence link

Tenant-specific implementation record:
- `implementation_id`, `tenant_id`, `system_id`, `system_version_id`, `control_id`, `control_version`.
- `implementation_state`: `not_started | planned | implemented | partially_implemented | exception | retired`.
- `owner`, `implementation_notes`, `exception_rationale`, `approved_by`, `approved_at`.
- `test_state`: `not_tested | passed | failed | inconclusive | stale`.
- `last_tested_at`, `next_test_due_at`.
- Evidence links to existing LTA evidence records by stable evidence identifier and tenant. Store the evidence reference, digest, artifact type, source, timestamp and verification result; avoid duplicating raw evidence payloads.

The implementation state and test state must remain separate. `implemented` does not mean `passed`; `passed` applies only to the named test, version, scope and date.

## 4. Data integrity, isolation and audit

- Enforce tenant scoping in the service layer and database query predicates. Add negative tests for cross-tenant read, update, delete, relationship traversal and export.
- Use foreign keys where supported and composite uniqueness constraints that include `tenant_id` for tenant-owned entities.
- Use opaque IDs; do not expose sequential database IDs as public identifiers.
- Use optimistic concurrency (`record_version` or ETag) to prevent lost updates.
- Use append-only assessment history for classification, applicability, approvals and exceptions. Corrections create superseding records with actor, timestamp and reason.
- Record governance mutations in the existing audit mechanism, but do not place unnecessary personal data or confidential assessment narratives in the audit ledger.
- Treat evidence references as untrusted until tenant ownership and digest verification have succeeded.
- Enforce request-size limits, strict enums, bounded strings/lists, canonical timestamps and schema versioning.
- Never accept tenant identity, reviewer identity or approval identity as authoritative from the request body; derive the actor from authentication and authorization context.
- Define retention and deletion policies per data class. Preserve only records that are required for the configured legal/business purpose; support legal holds and documented deletion where applicable.
- Back up and restore the governance database, and test restore integrity before production enablement.

## 5. Proposed API surface

All endpoints require tenant authentication. Administrative actions require explicit RBAC permissions and record the authenticated actor.

- `POST /api/v1/governance/systems` — create system.
- `GET /api/v1/governance/systems` — list tenant systems with pagination and filters.
- `GET /api/v1/governance/systems/{system_id}` — retrieve system.
- `PATCH /api/v1/governance/systems/{system_id}` — update mutable descriptive fields with concurrency control.
- `POST /api/v1/governance/systems/{system_id}/versions` — create immutable material version.
- `POST /api/v1/governance/systems/{system_id}/classifications` — create classification assessment.
- `POST /api/v1/governance/systems/{system_id}/classifications/{assessment_id}/review` — approve/reject with reviewer authorization.
- `GET /api/v1/governance/requirements` — read published legal requirements and filters.
- `GET /api/v1/governance/controls` — read published control catalogue.
- `POST /api/v1/governance/systems/{system_id}/requirements` — create requirement applicability assessment.
- `POST /api/v1/governance/systems/{system_id}/controls` — record control implementation.
- `POST /api/v1/governance/systems/{system_id}/evidence-links` — link an existing tenant-owned evidence record.

Avoid a generic endpoint that lets clients write arbitrary tables or set server-managed fields.

## 6. Storage and migration strategy

The existing product uses SQLite-backed audit/evidence storage. Before implementation, inspect the current database connection, migration and persistence conventions. Do not assume that adding tables to the evidence database is appropriate.

Preferred first implementation:
1. Add a separate governance repository module and schema version/migration mechanism.
2. Use the currently supported persistent database for the deployment; if SQLite is retained, validate Render persistent-disk attachment, backup, write concurrency and single-writer assumptions.
3. Keep governance entities separate from immutable evidence records; link them by tenant-scoped IDs and digests.
4. Make schema creation/migrations idempotent and safe on application restart.
5. Do not silently create production tables in a startup path without a tested migration/rollback plan.

If multi-instance or high-write deployment is required, assess PostgreSQL before production rather than relying on a shared SQLite file without a validated locking and storage model.

## 7. Minimum acceptance tests

### Tenant isolation
- Tenant A cannot read, list, update, delete, review, link or export Tenant B records.
- Guessing a valid foreign tenant's opaque ID returns a non-disclosing not-found/authorization response.
- Evidence links reject cross-tenant evidence IDs even when the digest is known.

### Classification integrity
- Missing intended purpose or deployment context produces `undetermined`, never an automatic low-risk/not-applicable result.
- Annex III sector keywords alone cannot produce a final high-risk or not-high-risk outcome.
- Every approved classification records legal source/version, rationale, assumptions, counterarguments and reviewer.
- Superseding an assessment preserves the original and records the actor and reason.

### Requirement and control registry
- Legal catalogue versions are immutable and can be queried by effective date.
- Unknown or superseded legal text versions cannot be silently selected as current.
- A not-applicable decision requires a reason and reviewer.
- Requirement-to-control mappings support many-to-many relationships and version pinning.

### Evidence and test semantics
- Implemented-but-untested controls remain `not_tested`.
- A test result is scoped to system version, control version, test version and timestamp.
- Stale evidence is not shown as a current pass.
- Hash verification failure or missing evidence yields `inconclusive`/failure, never pass.

### Security and operations
- Strict schema and payload bounds.
- RBAC tests for create, edit, classify, approve, publish catalogue and export.
- Audit mutation records identify authenticated actor and action without storing secrets.
- Migration idempotency, rollback and backup/restore tests.
- Pagination limits and stable ordering; no unbounded list endpoints.

## 8. Delivery sequence

1. **Inventory foundation:** database design, tenant-scoped repository, migrations, AI system CRUD, immutable system versions.
2. **Classification workflow:** explicit unknown states, Article 6/Annex III fact capture, reviewer approval and history. Classification rules must be versioned and counsel-reviewed.
3. **Requirements catalogue:** seed only reviewed legal requirements with official source references, effective dates and applicability conditions.
4. **Control registry:** map controls to requirements; keep implementation, test and applicability states distinct.
5. **Evidence links and exports:** connect existing evidence records and produce a signed/hash-verifiable governance export only after integrity semantics are tested.
6. **UI and workflow:** inventory, classification review, requirement applicability, control status, overdue reviews and exception approval.

## 9. Release gates

Do not enable this module for production tenants until:
- cross-tenant isolation tests pass;
- migrations and rollback are verified against a production-like persistent database;
- RBAC and authenticated actor attribution are tested;
- legal catalogue content has documented legal review and source-version pinning;
- classification outcomes preserve `undetermined` and human approval;
- exports clearly label scope, stale evidence, missing evidence and limitations;
- security review and CI are green.

**Release claim:** The module may be described as an AI system inventory and governance evidence registry. It must not be described as an automated legal classifier or a mechanism that makes an AI system EU AI Act compliant.
