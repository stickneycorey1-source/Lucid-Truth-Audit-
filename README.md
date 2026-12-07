# Lucid-Truth-Audit (LTA)

[![CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml)
[![Security suite](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml)
[![CodeQL](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml)
[![API health](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Fhealthz&label=API%20health)](https://lucid-truth-audit.onrender.com/healthz)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)

**Evidence-oriented security and governance infrastructure for applications that use large language models.**

Lucid-Truth-Audit (LTA) is a Python/FastAPI service that places configurable request controls, tenant-scoped AI governance records, and verifiable audit metadata around LLM application traffic. It includes authenticated guard and chat-completions routes, shadow ingestion, audit-chain verification, and a read-only governance console.

## Live service and project links

| Resource | Link | What it is |
|---|---|---|
| Public website | [lucid-truth-audit.onrender.com](https://lucid-truth-audit.onrender.com/) | Product overview |
| Governance console | [Open dashboard](https://lucid-truth-audit.onrender.com/dashboard) | Read-only browser console; authorized API key required to load tenant data |
| Business Simulation Lab | [Open simulator](https://lucid-truth-audit.onrender.com/simulator) | Synthetic-only business model scenarios; separate from production evidence |
| Liveness | [`/healthz`](https://lucid-truth-audit.onrender.com/healthz) | Public process/service health |
| Readiness | [`/readyz`](https://lucid-truth-audit.onrender.com/readyz) | Database and policy readiness |
| Latest release | [v2.4.0](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.0) | Published release |
| Source repository | [GitHub](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-) | Code, issues, changes |
| Documentation index | [docs/](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/tree/main/docs) | Technical documentation |
| API reference | [API_REFERENCE.md](docs/API_REFERENCE.md) | Current route summary |
| Architecture | [ARCHITECTURE.md](docs/ARCHITECTURE.md) | Components, trust boundaries, storage |
| Product overview | [OVERVIEW.md](docs/OVERVIEW.md) | Scope and operating model |
| Security policy | [SECURITY.md](SECURITY.md) | Vulnerability reporting and security posture |
| Pricing | [PRICING.md](docs/PRICING.md) | Licensing and pricing transparency |
| License | [Apache License 2.0](LICENSE) | Software license |

Production interactive API documentation at `/docs` is disabled by default. Use the versioned API reference in this repository; do not treat a production `/docs` URL as a supported link.

## Business Simulation Lab

Version 3.0 adds seeded Monte Carlo stress analysis, percentile outputs (P10/P50/P90), simulated operating-loss and cash-breach frequencies, one-factor-at-a-time sensitivity ranking, and explicit assumption-documentation coverage. Monte Carlo outputs use independent bounded uniform input shocks and are conditional on the selected ranges; they are not calibrated real-world probabilities or confidence intervals. The metadata indicator measures source/date/owner completeness only and does not verify truth or accuracy.

See [Business Simulation Lab 3.0 methodology](docs/BUSINESS_SIMULATION_LAB_3_0.md) for distributions, defaults, reproducibility requirements, limitations, and governance boundaries.

The optional browser-based simulator at `/simulator` provides six synthetic business models: enterprise SaaS, AI API provider, marketplace, fintech, healthcare operations, and logistics. It supports editable operating assumptions, base/upside/downside/stress scenarios, monthly operating metrics, 12-month revenue/cost/profit and cash projections, fixed-cost inflation, break-even analysis, and local JSON receipt export. The calculation engine is isolated from the application API and has deterministic Node.js regression tests in CI. Fintech transaction yield is modeled as per-active-account revenue; cash runway uses operating profit as an explicitly simplified cash-flow proxy.

The simulator runs calculations in the browser. Its results view includes accessible SVG charts for 12-month revenue/cost/profit trends, cash trajectory, and scenario comparisons, plus a rule-based analytical report covering executive assessment, unit economics, break-even, liquidity, scenario sensitivity, risk indicators, and validation actions. The report can be exported locally as HTML and is also included in the synthetic JSON receipt. The report is generated from the selected assumptions and deterministic model outputs; it is not an independent audit or professional opinion. It does not connect to customer systems, access production records, call model providers, write to the LTA audit ledger, or create cryptographically signed evidence. Its outputs are illustrative planning scenarios—not forecasts, valuations, credit decisions, legal conclusions, or proof of real business activity. Do not enter personal, confidential, patient, payment-card, or production data.

## What LTA does

### Runtime security gateway
- API-key authentication with tenant and administrator roles.
- Strict request models and bounded request handling.
- Input normalization and policy evaluation for suspicious text, prompt-injection patterns, and configured sensitive-data categories.
- Configurable input/output redaction and policy decisions.
- Authenticated chat-completions proxy and single-input guard endpoint.
- Rate limiting and upstream-provider URL/error controls.

### Audit and provenance
- SQLite-backed SHA-256 hash-linked audit records.
- Provenance metadata whose digest is included in version-2 audit entry hashing.
- Audit-chain verification and NDJSON export for administrators.
- Optional HMAC audit events and tenant checkpoints when a sufficiently long HMAC key is configured.
- Shadow ingestion that evaluates a prompt in memory and submits a digest—not the raw prompt—to the audit ledger.

### AI governance records
- Tenant-scoped AI-system inventory and version history.
- Versioned requirement catalogue records.
- Tenant-scoped applicability assessments linked to a system version and catalogue release.
- Immutable requirement and append-only assessment records, with supersession rather than silent replacement.
- Schema-version and database integrity checks.

The browser governance console is read-only. The authenticated API also exposes administrative mutation routes for authorized integrations; see the API reference.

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

All paths are relative to the deployed service base URL. All non-health routes require the applicable configured credential unless noted.

| Method | Route | Access | Purpose |
|---|---|---|---|
| GET | `/healthz` | Public | Liveness and version |
| GET | `/readyz` | Public | Readiness of the audit ledger and loaded policy packs |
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

For exact request/response details and route parameters, see [API_REFERENCE.md](docs/API_REFERENCE.md).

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

Then check `http://127.0.0.1:8000/healthz` and, in a local development configuration where FastAPI docs are enabled, `http://127.0.0.1:8000/docs`.

Configure tenant/admin keys and any provider/HMAC secrets through environment variables or a secret manager. Never commit credentials. Tenant and shadow API-key digests use versioned HMAC-SHA-256 with the dedicated `LTA_API_KEY_PEPPER` secret (minimum 32 UTF-8 bytes); configure the same persistent pepper on every instance, separately from API keys and audit-HMAC secrets. `LTA_TENANTS_JSON` precomputed digests must declare `key_hash_version: "hmac-sha256-v1"`; legacy unversioned SHA-256 hashes are rejected and must be re-provisioned. The main API uses `X-API-Key`; shadow ingestion uses its separately configured shadow credential. See [SECURITY.md](SECURITY.md) and [ARCHITECTURE.md](docs/ARCHITECTURE.md) before exposing an instance to a network.

## Storage and retention boundaries

The current audit ledger and governance store use SQLite. The audit-ledger implementation explicitly rejects PostgreSQL URLs; PostgreSQL support must not be assumed. Persistent deployments need durable storage, tested backups, and a recovery plan.

The shadow endpoint computes a SHA-256 digest of the submitted prompt and sends the digest, not the raw prompt, to the audit ledger. This is an endpoint-specific behavior—not a blanket zero-retention guarantee for every application component. Provider systems, reverse proxies, hosting logs, tracing, crash reports, and client applications are separate retention boundaries and must be configured and assessed independently.

## Rate-limiting scope

The current `SlidingWindowRateLimiter` stores counters in process memory. Supplying a Redis URL does not enable Redis-backed storage; the implementation logs a warning and continues with local memory. Limits therefore reset on process restart and are not shared across multiple instances. Do not treat this limiter as a distributed abuse-control boundary until a shared backend is implemented and tested.

## Security and verification

Repository workflows include CI, a security test suite, and CodeQL. Badges show the latest workflow status reported by GitHub; they do not prove the absence of vulnerabilities or certify production deployment security. Review [SECURITY.md](SECURITY.md), the [release history](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases), and the source for the exact commit you deploy.

Report suspected vulnerabilities through [GitHub Security Advisories](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/advisories/new), not a public issue.

## EU AI Act and governance scope

LTA can help organize technical controls, system records, requirement references, applicability assessments, and audit evidence relevant to an organization's AI governance work. It does not determine legal applicability, classify an AI system, provide legal advice, perform a conformity assessment, or certify compliance with Regulation (EU) 2024/1689 or any other framework.

A requirement record is not proof that the related obligation applies or that a control is implemented or effective. Catalogue content must be authoritative, sourced, version-pinned, and reviewed by competent personnel. A valid hash chain demonstrates consistency of recorded data under the verifier's threat model; it does not establish factual truth, source authority, completeness, legal currency, or legal sufficiency.

## Pricing and license

The source code is offered under the [Apache License 2.0](LICENSE), which permits commercial use subject to its terms. No public hosted-service price, paid plan, support rate, or enterprise quote is currently published. See [PRICING.md](docs/PRICING.md) for the distinction between the open-source license, infrastructure costs, and any separately negotiated services.

## Project status

The latest published release is [v2.4.0](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.0). Treat this as actively developed software; validate the exact release, deployment configuration, threat model, legal content, and operational controls before production use.
