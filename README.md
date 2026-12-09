# Lucid-Truth-Audit (LTA)

[![CI — Python 3.11 and simulator](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg?branch=main&label=CI)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml)
[![Pytest](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/pytest.yml/badge.svg?branch=main&label=Pytest)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/pytest.yml)
[![Coverage CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci_pytest.yml/badge.svg?branch=main&label=Coverage)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci_pytest.yml)
[![Security suite](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml/badge.svg?branch=main&label=Security%20tests)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml)
[![CodeQL](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml/badge.svg?branch=main&label=CodeQL)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml)
[![GitHub Pages](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/jekyll-gh-pages.yml/badge.svg?branch=main&label=Docs%20site)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/jekyll-gh-pages.yml)
[![API health](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Fhealthz&label=API%20health)](https://lucid-truth-audit.onrender.com/healthz)
[![API readiness](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Freadyz&label=API%20readiness)](https://lucid-truth-audit.onrender.com/readyz)
[![Turso staging evidence](https://img.shields.io/badge/Turso-preview%20validated-blue)](docs/TURSO_REMOTE_STORAGE_VALIDATION.md)
[![Live release gates](https://img.shields.io/github/issues/detail/state/stickneycorey1-source/Lucid-Truth-Audit-/50?label=live%20release%20gates)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50)
[![Performance baseline](https://img.shields.io/badge/performance-baseline%20pending-lightgrey)](docs/VALIDATION_AND_BENCHMARKS.md)
[![Latest release](https://img.shields.io/github/v/release/stickneycorey1-source/Lucid-Truth-Audit-?label=release)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Evidence-oriented security and governance infrastructure for applications that use large language models.**

Lucid-Truth-Audit (LTA) is a Python/FastAPI service that applies configurable request controls, tenant-scoped governance records, and verifiable audit metadata to LLM application traffic. It provides authenticated guard and chat-completions routes, shadow ingestion, audit-chain verification, and governance APIs.

The project is designed to support engineering controls and evidence collection. It is not a legal conformity assessment, certification, or guarantee that an AI system is safe or compliant.

## Project links

| Resource | Description |
|---|---|
| [Production service](https://lucid-truth-audit.onrender.com/) | Hosted application |
| [Governance console](https://lucid-truth-audit.onrender.com/dashboard) | Read-only browser console; authorized API key required for tenant data |
| [Business Simulation Lab](https://lucid-truth-audit.onrender.com/simulator) | Synthetic-only business scenario simulator |
| [Liveness](https://lucid-truth-audit.onrender.com/healthz) | Process and service health |
| [Readiness](https://lucid-truth-audit.onrender.com/readyz) | Audit-ledger, policy-pack, and configured rate-limiter readiness |
| [Source repository](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-) | Source, issues, and pull requests |
| [Documentation index](docs/) | Technical documentation |
| [API reference](docs/API_REFERENCE.md) | Routes and request/response behavior |
| [Architecture](docs/ARCHITECTURE.md) | Components, trust boundaries, and storage |
| [Turso validation record](docs/TURSO_REMOTE_STORAGE_VALIDATION.md) | Dated evidence, production boundary, and remaining live release gates |
| [Validation and benchmarks](docs/VALIDATION_AND_BENCHMARKS.md) | CI evidence, remote-storage checks, benchmark status, and reproducible measurement plan |
| [Terminology glossary](https://lucid-truth-audit.onrender.com/glossary) | Definitions for audit, provenance, tenant, and benchmark terms |
| [Security policy](SECURITY.md) | Vulnerability reporting |
| [Pricing and licensing](docs/PRICING.md) | License and service-pricing transparency |
| [Releases](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases) | Versioned releases |

Production interactive API documentation at `/docs` is disabled by default. Use the versioned API reference in this repository.

## Capability overview

### Runtime gateway
- API-key authentication with tenant and administrator roles.
- Strict request models and bounded request handling.
- Input normalization and policy evaluation for suspicious text, prompt-injection patterns, and configured sensitive-data categories.
- Configurable input/output redaction and policy decisions.
- Authenticated chat-completions proxy and single-input guard endpoint.
- Tenant-scoped sliding-window rate limits.
- Optional shared Redis rate limiting; Redis failures are fail-closed and return service-unavailable responses rather than silently falling back to per-process limits.
- Upstream-provider URL and error controls.

### Audit and provenance
- SQLite-backed SHA-256 hash-linked audit records.
- Version-2 audit entries bind the digest of canonical provenance JSON into the entry hash.
- Audit-chain verification and administrator NDJSON export.
- Optional HMAC audit events and tenant checkpoints when a sufficiently long HMAC key is configured.
- Shadow ingestion evaluates a prompt and submits a digest—not the raw prompt—to the audit ledger.

### AI governance records
- Tenant-scoped AI-system inventory and version history.
- Versioned requirement catalogue records.
- Tenant-scoped applicability assessments linked to a system version and catalogue release.
- Append-only assessment records with supersession rather than silent replacement.
- Schema-version and database integrity checks.

The browser governance console is read-only. Authorized integrations can use the authenticated API mutation routes documented in [API_REFERENCE.md](docs/API_REFERENCE.md).

## Production service status

The public health endpoints are useful operational signals, not a complete security or durability assessment.

- `/healthz` reports process/service health and loaded policy packs.
- `/readyz` checks the audit ledger, loaded policy packs, and the configured rate-limiter backend. Its response includes `rate_limiter_ok` and `rate_limiter_shared`.
- When Redis is configured, the readiness check pings Redis. A Redis failure causes readiness to fail; request rate limiting does not silently downgrade to local memory.
- Without Redis configuration, the limiter operates in process-local memory. That mode is not shared across instances and its counters reset when the process restarts.
- A successful health or readiness response does not prove that audit records survive redeploys, that backups can be restored, or that all production controls are effective.

### Rate-limit verification

A controlled production check using the isolated test tenant sent six sequential authenticated requests to `POST /api/v1/guard`: the first five returned HTTP 200 and the sixth returned HTTP 429 with `resilience.rate_limit_exceeded`. This verifies the configured five-request budget for that test tenant at the time of the check. It does not independently establish concurrent cross-instance behavior under production load.

## Request and evidence flow

```mermaid
flowchart TD
    A[Client] --> B[Authentication and rate limits]
    B -->|Rejected| X[Reject]
    B -->|Accepted| C[Request validation]
    C --> D[Normalization and policy evaluation]
    D -->|Blocked| Y[Block and record event]
    D -->|Allowed| E[Configured provider or shadow path]
    E --> F[Output checks and redaction]
    F --> G[Audit metadata and response]
```

The exact path depends on endpoint and configuration. A policy allow decision does not establish that a model response is true, complete, unbiased, or appropriate for a particular use.

## API route summary

All paths are relative to the deployed service base URL. Non-health routes require the applicable configured credential.

| Method | Route | Access | Purpose |
|---|---|---|---|
| GET | `/healthz` | Public | Liveness and version |
| GET | `/readyz` | Public | Audit-ledger, policy-pack, and rate-limiter readiness |
| GET | `/version` | Public | Build/commit metadata |
| GET | `/v1/policies` | Tenant | List loaded policy packs |
| POST | `/api/v1/guard` | Tenant | Guard a single input |
| POST | `/v1/chat/completions` | Tenant | OpenAI-style chat-completions proxy |
| POST | `/v1/shadow/ingest` | Shadow credential | Evaluate and record a shadow prompt digest |
| GET | `/v1/audit/verify` | Admin | Verify the SHA-256 audit chain |
| GET | `/v1/audit/export` | Admin | Export audit records as NDJSON |
| GET | `/v1/audit/events` | Tenant | Read configured HMAC audit events |
| POST | `/v1/audit/checkpoint` | Tenant | Create an HMAC checkpoint |
| POST | `/v1/audit/checkpoint/verify` | Tenant | Verify a checkpoint |
| GET | `/metrics` | Admin | Prometheus metrics |
| GET/POST/PATCH | `/api/v1/governance/systems...` | Tenant read; admin write | AI-system inventory and versions |
| GET | `/api/v1/governance/requirements...` | Tenant | Requirement catalogue |
| GET/POST | `/api/v1/governance/.../requirements...` | Tenant read; admin write | Applicability assessments |

For exact schemas, parameters, and response examples, see [API_REFERENCE.md](docs/API_REFERENCE.md).

## Quickstart

Requirements: Python 3.11 or 3.12, Git, and the dependencies in `requirements.txt`.

```bash
git clone https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git
cd Lucid-Truth-Audit-
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
pytest -q
```

Run the application using the repository's deployment entry point:

```bash
uvicorn lta.app:app --host 127.0.0.1 --port 8000
```

Then check `http://127.0.0.1:8000/healthz`. In a local development configuration where FastAPI docs are enabled, interactive docs are available at `http://127.0.0.1:8000/docs`.

Configure tenant/admin keys and any provider/HMAC secrets through environment variables or a secret manager. Never commit credentials.

### Authentication and key configuration

- The main API uses `X-API-Key`.
- Tenant and shadow API-key digests use versioned HMAC-SHA-256 with the dedicated `LTA_API_KEY_PEPPER` secret (minimum 32 UTF-8 bytes).
- Use the same persistent pepper on every application instance. Keep it separate from API keys and audit-HMAC secrets.
- Precomputed `LTA_TENANTS_JSON` digests must declare `key_hash_version: "hmac-sha256-v1"`. Legacy unversioned SHA-256 hashes are rejected and must be re-provisioned.
- Shadow ingestion uses its separately configured shadow credential.
- The optional `LTA_TEST_API_KEY` provisions a separate least-privilege test tenant when configured. It requires at least 32 characters, uses tenant ID `lta-rate-limit-test`, role `client`, policy pack `general_enterprise`, and mock provider. Its default limit is 5 requests per minute and can be adjusted with `LTA_TEST_RATE_LIMIT_RPM`. Do not use this test credential as an administrator key.

See [SECURITY.md](SECURITY.md) and [ARCHITECTURE.md](docs/ARCHITECTURE.md) before exposing an instance to a network.

## Storage, retention, and deployment boundaries

The current audit ledger and governance store use SQLite. The audit-ledger implementation explicitly rejects PostgreSQL URLs; PostgreSQL support must not be assumed. Persistent deployments need durable storage, tested backups, and a recovery plan.

The shadow endpoint computes a SHA-256 digest of the submitted prompt and sends the digest, not the raw prompt, to the audit ledger. This is endpoint-specific behavior—not a blanket zero-retention guarantee for every application component. Provider systems, reverse proxies, hosting logs, tracing, crash reports, and client applications are separate retention boundaries and must be configured and assessed independently.

The repository's deployment configuration is not proof of the live hosting runtime, plan, attached persistent disk, environment variables, or backup configuration. Verify those independently in the hosting environment.

## CI, security, and evidence

The repository includes GitHub Actions workflows for Python tests, coverage-oriented CI, security tests, CodeQL analysis, and the GitHub Pages documentation site. The badges above report workflow status; they are not vulnerability-free attestations.

Workflows run their configured test selections. A green workflow does not mean every test file, every production integration, or every adversarial scenario has been exercised. Review the workflow definitions and artifacts for the exact commit under assessment.

- [GitHub Actions](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
- [Code scanning alerts](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/code-scanning)
- [Release history](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases)
- [Security policy](SECURITY.md)

Report suspected vulnerabilities through [GitHub Security Advisories](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/advisories/new), not a public issue.

## Latest verification snapshot — 2026-12-09

The latest `main` commit (`eef01979168fbd790fee8ad37d3d6364dfc77dd9`) is deployed to Render; deployment `dep-dccg7euk1f9s73ad9aq0` reports `live`. This is a documentation-only commit that includes the application security fix introduced in `1521b02d86c194d429a1358369baa571edf9ece8`. All six GitHub Actions workflows completed successfully for `eef0197`:

| Workflow | Run | Result |
|---|---:|---|
| Lucid-Truth-Audit CI | [run 48252676739](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676739) | Success |
| pytest | [run 48252676434](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676434) | Success |
| Security & Audit Test Suite | [run 48252676685](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676685) | Success |
| CI — Pytest & Branch Coverage | [run 48252676426](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676426) | Success |
| CodeQL Advanced | [run 48252676415](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676415) | Success |
| GitHub Pages | [run 48252676449](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676449) | Success |

Fresh production endpoint checks on 2026-12-09:
- `/`: fetched successfully; homepage metadata and current release evidence inspected.
- `/healthz`: `status: ok`, version `2.4.0`, four policy packs loaded.
- `/readyz`: `ready: true`; database, ledger, HMAC audit, and shared rate-limiter checks all returned true.
- `/openapi.json`: HTTP 404 as intentionally required by the existing security boundary; use the maintained Markdown API reference.

These are point-in-time checks. They do not prove multi-instance storage safety, backup recovery, or production Turso activation. Turso staging evidence remains separate: the preview primary chain verified 9 entries, the HMAC chain verified 2 entries, checkpoint creation/verification succeeded, and five concurrent benign guard requests returned HTTP 200 on one preview instance. That is not a multi-instance concurrency result. SQLite remains the production storage assumption until effective configuration and authenticated diagnostics establish otherwise.

A fresh Agent Ready production scan completed on 2026-12-09: 79/100 (Good), `llms.txt` 100/100, accessibility 100/100. Its root-page findings include metadata and discovery improvements. The scanner also recommends a public OpenAPI schema; LTA intentionally keeps `/openapi.json` disabled, so that recommendation is not accepted as a change request. [Production scan](https://agent-ready.dev/scan/UaasLkHLIX).

No CodSpeed repository or performance run is connected to this project. No latency, throughput, or memory-performance baseline is published. Existing CI and staging request checks are functional/integration evidence, not performance benchmarks. See [Validation and benchmarks](docs/VALIDATION_AND_BENCHMARKS.md) and [open release gates](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50).

## EU AI Act and governance scope

LTA can help organize technical controls, system records, requirement references, applicability assessments, and audit evidence relevant to an organization's AI governance work. It does not determine legal applicability, classify an AI system, provide legal advice, perform a conformity assessment, or certify compliance with Regulation (EU) 2024/1689 or any other framework.

A requirement record is not proof that the related obligation applies or that a control is implemented or effective. Catalogue content must be authoritative, sourced, version-pinned, and reviewed by competent personnel. A valid hash chain demonstrates consistency of recorded data under the verifier's threat model; it does not establish factual truth, source authority, completeness, legal currency, or legal sufficiency.

## Business Simulation Lab

The Business Simulation Lab provides synthetic business-model scenarios with editable assumptions, base/upside/downside/stress cases, operating metrics, 12-month revenue/cost/profit and cash projections, break-even analysis, and local receipt export.

Monte Carlo and scenario outputs are conditional on selected assumptions and ranges; they are not calibrated real-world probabilities, confidence intervals, forecasts, valuations, credit decisions, or proof of real business activity. The simulator runs separately from production evidence paths. It does not connect to customer systems, access production records, call model providers, write to the LTA audit ledger, or create cryptographically signed evidence. Do not enter personal, confidential, patient, payment-card, or production data.

See [Business Simulation Lab methodology](docs/BUSINESS_SIMULATION_LAB_3_0.md) for distributions, defaults, reproducibility requirements, limitations, and governance boundaries.

## Pricing and license

The source code is offered under the [Apache License 2.0](LICENSE), which permits commercial use subject to its terms. No public hosted-service price, paid plan, support rate, or enterprise quote is currently published. See [PRICING.md](docs/PRICING.md) for the distinction between the open-source license, infrastructure costs, and separately negotiated services.

## Project status

The latest published release is [v2.4.0](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.0). Treat this as actively developed software. Validate the exact release, deployment configuration, threat model, legal content, and operational controls before production use.

A proposed [v2.4.1 patch-release candidate](docs/RELEASE_NOTES_v2.4.1.md) is under review; it is not yet published or deployed. The latest published release remains v2.4.0.

### Remote Turso audit storage (integration candidate)

LTA includes an opt-in remote Turso backend for separate primary-ledger and HMAC databases. Preview integration checks verified both stores and their recorded chains, but true two-instance concurrency, controlled outage/recovery, and formal restart/redeploy acceptance remain open. Production liveness and readiness endpoints were directly checked on 2026-12-08; production Turso activation remains unverified. Keep SQLite as the production assumption until the release gates in [issue #50](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50) are closed. See the [Turso guide](docs/TURSO_REMOTE_STORAGE.md), [validation record](docs/TURSO_REMOTE_STORAGE_VALIDATION.md), and [validation/benchmark record](docs/VALIDATION_AND_BENCHMARKS.md).
