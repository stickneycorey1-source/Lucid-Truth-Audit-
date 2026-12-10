# Lucid-Truth-Audit (LTA)

[![CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml)
[![Pytest](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/pytest.yml/badge.svg?branch=main)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/pytest.yml)
[![Coverage](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci_pytest.yml/badge.svg?branch=main)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci_pytest.yml)
[![Security tests](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml/badge.svg?branch=main)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml)
[![CodeQL](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml/badge.svg?branch=main)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml)
[![Documentation site](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/jekyll-gh-pages.yml/badge.svg?branch=main)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/jekyll-gh-pages.yml)
[![Production health](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Fhealthz&label=production%20health)](https://lucid-truth-audit.onrender.com/healthz)
[![Production readiness](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Freadyz&label=production%20readiness)](https://lucid-truth-audit.onrender.com/readyz)
[![Agent readability](https://img.shields.io/badge/Agent%20Readability-79%2F100-yellow)](https://agent-ready.dev/scan/PnWO2-Z3p-)
[![Latest published release](https://img.shields.io/github/v/release/stickneycorey1-source/Lucid-Truth-Audit-)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Evidence-oriented security and governance infrastructure for applications that use large language models.**

Lucid-Truth-Audit (LTA) is a Python/FastAPI application-layer gateway and governance service. It provides configurable request controls, tenant-scoped governance records, and cryptographically verifiable audit metadata for LLM application traffic.

LTA is an engineering control and evidence-collection component. It does **not** determine legal applicability, certify regulatory conformity, guarantee compliance, or prove that model outputs are true or safe.

## Current release state

| Item | Verified state |
|---|---|
| Source branch | **main** |
| Deployed source commit | **c14aebeeb1d352ae6011d069395e60c8e351542d** |
| Runtime application version in source | **2.4.1** |
| Render deployment | **dep-dcd5mv3m8hqs73e0ap00 — live** |
| Latest published GitHub release | **v2.4.0** |
| Latest main CI set | Six workflows completed successfully for commit c14aebe on 2026-12-10 |
| Production Render service shape observed | Python runtime, Free plan, one instance |
| Agent Ready scan | 79/100 overall; llms.txt 100/100; accessibility 100/100 |

The deployed application version and the latest published GitHub release tag are different facts: the deployed source reports version 2.4.1, while the latest published GitHub release remains v2.4.0. No v2.4.1 GitHub release is claimed here.

## Project links

| Resource | Purpose |
|---|---|
| [Production service](https://lucid-truth-audit.onrender.com/) | Hosted application |
| [Health](https://lucid-truth-audit.onrender.com/healthz) | Liveness response |
| [Readiness](https://lucid-truth-audit.onrender.com/readyz) | Dependency and policy readiness response |
| [Governance console](https://lucid-truth-audit.onrender.com/dashboard) | Read-only browser console |
| [Business Simulation Lab](https://lucid-truth-audit.onrender.com/simulator) | Synthetic scenario simulator |
| [API docs in repository](docs/API_REFERENCE.md) | Maintained route and access reference |
| [Documentation index](docs/README.md) | Documentation catalogue |
| [Architecture](docs/ARCHITECTURE.md) | Components, trust boundaries, storage |
| [Security policy](SECURITY.md) | Private vulnerability reporting |
| [Testing and CI](docs/TESTING.md) | Test commands and workflow scope |
| [Security review](docs/SECURITY_REVIEW_2026-12-10.md) | Dated, scoped review record |
| [Validation and benchmarks](docs/VALIDATION_AND_BENCHMARKS.md) | CI, deployment, agent-readability, and benchmark evidence |
| [Release notes](docs/RELEASE_NOTES_v2.4.1.md) | Deployed 2.4.1 build notes |
| [GitHub Actions](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions) | Workflow runs |
| [GitHub releases](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases) | Published release tags |

Production interactive OpenAPI/Swagger is intentionally disabled. The maintained Markdown API reference is the public API contract; the absence of a public OpenAPI document is a deliberate security/discovery trade-off, not an undocumented omission.

## What LTA provides

### Gateway and policy controls
- API-key authentication with tenant and administrator roles.
- Request schema validation and bounded request handling.
- Unicode normalization and configurable prompt-injection/evasion checks.
- Configurable sensitive-data detection and redaction.
- Guard and OpenAI-style chat-completions routes.
- Provider selection and upstream URL/error controls.
- Tenant-scoped sliding-window rate limiting.
- Optional Redis-backed shared rate limiting using an atomic server-side operation; if the configured shared backend is unavailable, requests fail closed rather than silently falling back to local counters.

### Audit and provenance
- SHA-256 hash-linked audit records.
- Version-2 audit entries bind the digest of canonical provenance JSON into the entry hash.
- Chain verification and administrator NDJSON export.
- Optional HMAC audit events and tenant checkpoints.
- HMAC key rotation support: the current key signs new events; configured prior keys are accepted for verification of retained history and checkpoints.
- Shadow ingestion evaluates a submitted prompt and sends its digest—not the raw prompt—to the audit ledger.

### Governance records
- Tenant-scoped AI-system inventory and version history.
- Versioned requirement catalogue records.
- Tenant-scoped applicability assessments linked to system versions and catalogue releases.
- Append-only assessment history with explicit supersession.

The browser governance console is read-only. Authorized API routes provide the documented administrative mutation operations.

## Architecture at a glance

~~~mermaid
flowchart TD
  A[Client application] --> B[Authentication and rate limits]
  B -->|Rejected| X[Reject]
  B -->|Accepted| C[Request validation]
  C --> D[Normalization and policy evaluation]
  D -->|Blocked| Y[Block and record event]
  D -->|Allowed| E[Configured provider path]
  E --> F[Output checks and redaction]
  F --> G[Audit metadata and response]
  H[Shadow ingestion] --> I[Evaluate and hash input]
  I --> J[Audit ledger]
  G --> J
  J --> K[Chain verification and export]
  L[Governance API] --> M[Tenant systems, versions and assessments]
~~~

This is a logical overview. Not every endpoint traverses every stage; shadow ingestion does not call an upstream model.

## API route summary

All routes are relative to the service base URL. Except for health/readiness/version routes, authentication is required as documented.

| Method | Route | Access | Purpose |
|---|---|---|---|
| GET | /healthz | Public | Liveness and version |
| GET | /readyz | Public | Ledger, configured HMAC backend, policy, and rate-limiter readiness |
| GET | /version | Public | Build and commit metadata |
| GET | /v1/policies | Tenant | List loaded policy packs |
| POST | /api/v1/guard | Tenant | Evaluate one input |
| POST | /v1/chat/completions | Tenant | Policy-controlled chat-completions proxy |
| POST | /v1/shadow/ingest | Shadow credential | Evaluate and persist input digest metadata |
| GET | /v1/audit/verify | Admin | Verify SHA-256 audit chain |
| GET | /v1/audit/export | Admin | Export audit records as NDJSON |
| GET | /v1/audit/events | Tenant | Read configured HMAC events |
| POST | /v1/audit/checkpoint | Tenant | Create HMAC checkpoint |
| POST | /v1/audit/checkpoint/verify | Tenant | Verify checkpoint |
| GET | /metrics | Admin | Prometheus metrics |
| GET/POST/PATCH | /api/v1/governance/... | Tenant read; admin write | AI-system and governance records |

See [API_REFERENCE.md](docs/API_REFERENCE.md) for route details and access boundaries.

## Quickstart

Requirements: Python 3.11 or 3.12, Git, and the packages in requirements.txt.

~~~bash
git clone https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git
cd Lucid-Truth-Audit-
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest -q
~~~

Run the application:

~~~bash
uvicorn lta.app:app --host 127.0.0.1 --port 8000
~~~

Then request http://127.0.0.1:8000/healthz. Configure credentials and provider/HMAC secrets through environment variables or a secret manager. Never commit credentials or paste them into issues, pull requests, logs, or chat.

## Important configuration boundaries

- Main API authentication uses the X-API-Key header.
- Tenant/shadow API-key digests use HMAC-SHA-256 with the dedicated LTA_API_KEY_PEPPER secret (minimum 32 UTF-8 bytes). Keep the same persistent pepper across instances; it is separate from API keys and audit-HMAC keys.
- Shadow ingestion uses its separately configured credential.
- AUDIT_HMAC_KEY is the active signing key and must be at least 32 bytes.
- AUDIT_HMAC_PREVIOUS_KEYS is an optional JSON array of historical verification keys (up to 10); a single raw prior key is also accepted for compatibility. Never place key values in documentation or source control.
- The optional Redis backend is configured with LTA_REDIS_URL. Without it, rate limiting is process-local and is not shared across instances.
- The primary audit ledger and HMAC event log are distinct stores. If remote Turso is used, configure separate database URLs and database-scoped tokens for each.

See [TURSO_REMOTE_STORAGE.md](docs/TURSO_REMOTE_STORAGE.md) for remote-store configuration and activation gates.

## Storage and deployment caveats

The repository supports SQLite and a remote Turso integration path. Production storage mode must be established from the live service's effective configuration and runtime diagnostics; a healthy endpoint alone does not prove which backend is active.

**Render configuration drift was observed on 2026-12-10.** The live service metadata reported a Python runtime, Free plan, and one instance, while the repository's render.yaml describes a Docker service, Starter plan, and persistent disk. Treat the blueprint as desired configuration, not proof of the live service shape. Verify the actual mounted disk, effective environment, storage backend, backup process, and restore path before relying on persistence or making durability claims.

A successful /healthz or /readyz response does not prove backup recovery, cross-instance consistency, HMAC historical integrity, or regulatory compliance. A digest is not anonymization. The shadow endpoint's digest-only ledger behavior is not a blanket zero-retention guarantee for providers, proxies, logs, tracing, crash reports, backups, or clients.

## CI, tests, and evidence

The current GitHub Actions configuration includes:
- Python CI with Node simulator tests, dependency audit, pytest/coverage, Docker build, and endpoint-gap tests.
- A dedicated pytest workflow.
- A coverage workflow.
- A security and audit test workflow.
- CodeQL analysis.
- GitHub Pages documentation deployment.
- A manually dispatched isolated Turso staging validation workflow.

For commit c14aebeeb1d352ae6011d069395e60c8e351542d, six push-triggered workflows completed successfully on 2026-12-10: main CI, pytest, coverage, security suite, CodeQL, and Pages. This confirms those configured workflows passed for that commit; it does not establish that every test file, manual staging workflow, live integration, or production recovery scenario was exercised.

See [TESTING.md](docs/TESTING.md) and [VALIDATION_AND_BENCHMARKS.md](docs/VALIDATION_AND_BENCHMARKS.md) for run identifiers and scope.

## Agent and crawler readability

The 2026-12-10 Agent Ready scan reported:
- Overall Vercel Agent Readability score: 79/100 (Good).
- llms.txt: 100/100.
- Accessibility: 100/100.
- Three pages scanned.
- The root-page scan flagged missing canonical/Open Graph/JSON-LD metadata and a Markdown mirror.
- The scanner did not find a root OpenAPI schema. LTA intentionally disables public OpenAPI publication; that finding is documented rather than automatically treated as a defect.

[View the Agent Ready scan](https://agent-ready.dev/scan/PnWO2-Z3p-).

## Security, legal, and assurance boundaries

LTA is not a legal adviser, conformity-assessment body, certification scheme, identity provider, or substitute for human oversight. It does not decide whether the EU AI Act applies to a system, classify the system, or guarantee compliance.

A valid hash chain demonstrates consistency of recorded data under the verifier's threat model. It does not establish factual truth, source authority, completeness, legal currency, or legal sufficiency. Policy checks are configuration-dependent and cannot guarantee detection of every attack or unsafe output.

Report vulnerabilities privately using [GitHub Security Advisories](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/advisories/new). Read [SECURITY.md](SECURITY.md) before production deployment.
