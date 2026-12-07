# Lucid-Truth-Audit (LTA)

[![CI — Python 3.11 and simulator](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg?branch=main&label=CI)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml)
[![Pytest](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/pytest.yml/badge.svg?branch=main&label=Pytest)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/pytest.yml)
[![Coverage CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci_pytest.yml/badge.svg?branch=main&label=Coverage)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci_pytest.yml)
[![Security suite](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml/badge.svg?branch=main&label=Security%20tests)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml)
[![CodeQL](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml/badge.svg?branch=main&label=CodeQL)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml)
[![GitHub Pages](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/jekyll-gh-pages.yml/badge.svg?branch=main&label=Docs%20site)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/jekyll-gh-pages.yml)
[![API health](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Fhealthz&label=API%20health)](https://lucid-truth-audit.onrender.com/healthz)
[![API readiness](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Freadyz&label=API%20readiness)](https://lucid-truth-audit.onrender.com/readyz)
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
- SQLite- or Turso-backed SHA-256 hash-linked audit records.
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

The audit ledger and HMAC audit log support local SQLite by default and optional remote Turso Cloud storage through the official `turso-serverless` DB-API driver. The primary SHA-256 ledger and HMAC event log must use separate databases because each owns an `audit_events` table.

To enable the two remote stores, configure these four variables in the hosting provider's secret/environment settings:

- `TURSO_DATABASE_URL` and `TURSO_AUTH_TOKEN` for the primary SHA-256 ledger.
- `TURSO_HMAC_DATABASE_URL` and `TURSO_HMAC_AUTH_TOKEN` for the separate HMAC audit log.

When a Turso URL is configured, its matching token is mandatory. Startup fails closed if the token or remote driver is unavailable; the application does not silently fall back to local SQLite. Turso URL variables take precedence over the legacy `LTA_AUDIT_DB_URL` and `AUDIT_DB_PATH` / `LTA_HMAC_AUDIT_DB_PATH` settings. Keep the API-key pepper, audit-HMAC key, and both Turso auth tokens as distinct secrets.

Remote append operations use explicit `BEGIN IMMEDIATE` transactions so sequence allocation and hash-chain writes are serialized at the database, not merely by a process-local lock. The serverless driver maintains transaction state across its HTTP requests; network or transaction failures are surfaced rather than transparently retried.

Switching to a new Turso database does not automatically migrate existing SQLite audit history. A newly initialized remote ledger is a separate chain; do not represent it as a continuation of prior local records. Any historical migration requires a separately reviewed, integrity-preserving import and verification procedure. The governance store remains SQLite-backed in this release. Persistent deployments still need tested backups, restore procedures, and a recovery plan.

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
