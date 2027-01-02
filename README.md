<div align="center">

# TRUVELL

### Evidence before assurance. Verification before claims.

**Enterprise AI Security & Compliance Gateway**  
*Lucid-Truth-Audit (LTA) · Production v2.4.3 (verified 2026-12-23 at 860d27c)*

[![Agent Ready](https://agent-ready.dev/api/badge/truvell.live)](https://agent-ready.dev/scan/MgmCQxNLDF)
[![CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
[![CI — Pytest & Branch Coverage](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci_pytest.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci_pytest.yml)
[![CodeQL Advanced](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml)
[![Security & Audit Test Suite](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml)
[![Turso staging validation](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/turso-staging-validation.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/turso-staging-validation.yml)
[![GitGuardian](https://img.shields.io/badge/GitGuardian-passing-008052?style=flat-square&logo=gitguardian&logoColor=white)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/pull/92/checks)
[![Secuarden Scan](https://img.shields.io/badge/Secuarden_Scan-PASS_%280C%2F0H%2F0M%29-008052?style=flat-square)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/pull/92)
[![Production](https://img.shields.io/badge/production-v2.4.3-0f766e?style=flat-square)](docs/RELEASE_NOTES_v2.4.3.md)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/security-policy-informational?style=flat-square)](SECURITY.md)
[![Pricing](https://img.shields.io/badge/pricing-proposal_only-lightgrey?style=flat-square)](docs/PRICING.md)
[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

[Website](https://truvell.live/) · [API](https://api.truvell.live/) · [Repository](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-) · [Documentation index](docs/README.md)

</div>

---

## Product

**Truvell** is the product identity for **Lucid-Truth-Audit (LTA)**, an API gateway and governance layer for inspecting AI application traffic, applying configurable policy controls, mediating model-provider requests, and recording integrity-oriented audit evidence.

Truvell is built around a straightforward principle:

> Security and compliance claims should be traceable to a specific implementation, configuration, test, and deployment—not merely asserted.

### Release status

- **Latest GitHub release:** [v2.4.3](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.3) (tagged on GitHub 2026-12-20; live production verified 2026-12-23 at `860d27c`)
- **Production environment:** [api.truvell.live](https://api.truvell.live/)
- **Release state:** `v2.4.3` is tagged and published as Latest on GitHub (includes PR #84). Read-only production checks on 2026-12-23 confirmed `/healthz` and `/readyz` report runtime version `2.4.3` and `/version` reports commit `860d27c` (`production`).
- **Last verified production version:** 2.4.3 (includes PR #84 and PR #91). See [docs/RELEASE_NOTES_v2.4.3.md](docs/RELEASE_NOTES_v2.4.3.md).
Live, read-only production checks on 2026-12-19 confirmed healthy service and readiness responses and the expected runtime version. The hosting platform reported the production deployment as live and aligned with GitHub `main` at the time of verification. These are point-in-time observations, not an uptime guarantee, independent certification, or legal conformity assessment.

## What it does

| Capability | Description |
|---|---|
| AI gateway | FastAPI service with a chat-completion gateway and a guard/inspection interface. |
| Tenant security | Tenant-aware API-key authentication, role separation, and per-tenant rate limits. |
| Input inspection | Prompt-injection detection, canonicalization, bounded request validation, and policy evaluation. |
| Sensitive-data controls | Configurable detection and redaction for supported sensitive-data patterns. |
| Output inspection | Policy checks on model output before returning a governed response. |
| Policy catalogue | Four configured policy domains: general enterprise, finance/PCI, healthcare/HIPAA, and logistics/FMCSA. |
| Provider mediation | Configurable provider adapters and mock/test provider support. |
| Audit evidence | Append-oriented audit records, chain verification, and HMAC audit/checkpoint facilities when configured.  (v2.4.3 adds a pre-execution durable `EXECUTE_PENDING` audit intent gate before provider calls, failing closed with HTTP `503` on append failure.)|
| Shadow ingestion | Separate shadow event ingestion path, distinct from active request enforcement. |
| Operations | Health, readiness, version, metrics, dashboard, and simulator surfaces. |

Feature availability and effectiveness depend on the deployed configuration, tenant assignment, provider, and connected dependencies. A policy-pack name is not proof of legal compliance or certification.

## Architecture overview

~~~mermaid
flowchart LR
    Client[AI application] --> Gateway[Truvell API]
    Gateway --> Auth[Tenant authentication]
    Auth --> Normalize[Canonicalization and input checks]
    Normalize --> Policy[Policy evaluation]
    Policy --> Provider[Configured model provider]
    Provider --> Output[Output inspection]
    Output --> Response[Governed response]
    Gateway --> Ledger[Audit ledger]
    Ledger --> Integrity[Chain and HMAC verification]
    Shadow[Shadow event client] -.-> ShadowAPI[Separate shadow ingestion]
    ShadowAPI -.-> Ledger
~~~

The shadow-ingestion path is separate from the active request path and must not be interpreted as an enforcement decision. Audit integrity mechanisms can help detect changes to recorded data; they do not independently prove that the original event was true, complete, authoritative, or lawfully collected.

## API surface

The production API is intentionally configured without public interactive OpenAPI documentation. The following core routes are covered by the application integration tests; check the deployed route configuration and authorization requirements before use.

| Route | Method | Purpose |
|---|---:|---|
| /v1/chat/completions | POST | Tenant-authenticated chat-completion gateway. |
| /api/v1/guard | POST | Guard/inspection interface. |
| /v1/shadow/ingest | POST | Shadow event ingestion. |
| /v1/policies | GET | Authenticated policy catalogue. |
| /v1/audit/verify | GET | Audit-chain verification. |
| /v1/audit/export | GET | Audit export. |
| /healthz | GET / HEAD | Service liveness status. |
| /readyz | GET / HEAD | Service readiness status and runtime release version. |
| /version | GET | Build metadata, including commit and environment; it does not return the release number. |
| /metrics | GET | Administrative metrics. |

Additional product and agent-discovery routes include /, /index.md, /glossary, /glossary.md, /dashboard, /simulator, /llms.txt, /llms-full.txt, /AGENTS.md, and sitemap/robots resources. Their exact content can evolve with the deployed application.

- [Production health](https://api.truvell.live/healthz)
- [Production readiness](https://api.truvell.live/readyz)
- [Production version](https://api.truvell.live/version)

## Quick start

### Requirements

- Python 3.11 or 3.12
- Git
- A supported audit/database and rate-limiter configuration for the intended deployment
- Provider credentials only when using a live upstream model provider

### Local installation

~~~bash
git clone https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git
cd Lucid-Truth-Audit-
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn lta.app:app --host 127.0.0.1 --port 8000
~~~

The local API is available at http://127.0.0.1:8000. Review configuration code and set required environment variables before using real tenant credentials, external providers, or persistent data. Never commit secrets.

### Test

~~~bash
pytest
~~~

Red-team and regression checks use native `pytest` only (no Node or external runner required).

For release validation, run the repository CI workflow and dependency/security checks. Record the tested commit, runtime version, Python version, configuration profile, and results. A local test pass alone does not establish production readiness.

## Security and data handling

- Keep API keys, peppers, database tokens, and HMAC keys in a managed secret store.
- Apply least-privilege tenant roles and a controlled credential-rotation process.
- Treat prompts, provider responses, metadata, and retrieved content as untrusted input.
- Keep shadow telemetry distinct from active enforcement.
- Verify audit integrity using protected administrative interfaces.
- Test fail-closed behavior when required database, audit, or rate-limiter dependencies are unavailable.
- Review provider, application, platform, observability, and backup retention separately before making a zero-retention claim.

Do not submit personal, confidential, regulated, or production data to a development/evaluation deployment until data flows, retention, access, contractual terms, and legal basis have been reviewed.

See [SECURITY.md](SECURITY.md) and [Security & data handling](docs/SECURITY_AND_DATA_HANDLING.md).

## Governance and assurance boundaries

Truvell is designed to support technical governance work that may be relevant to the EU AI Act, NIST AI RMF, ISO/IEC 42001, OWASP guidance for LLM applications, GDPR, HIPAA, PCI DSS, and logistics/FMCSA workflows where applicable.

These are reference frameworks and potential control-mapping areas—not certifications, legal opinions, attestations, or proof of compliance. Applicability depends on the system, intended purpose, risk classification, organization, data, jurisdiction, deployment, evidence, and qualified assessment.

Read [Governance & assurance](docs/GOVERNANCE_AND_ASSURANCE.md) for the evidence model and limitations.

## Pricing

Commercial pricing remains a **proposal**, not an active checkout or binding offer: Community $0 (self-hosted), a proposed $3,500 one-time Design Partner Pilot, Team target $499/month, Business target $1,499/month, and Enterprise planning target $30,000/year or custom scope. No self-service subscriptions or metered entitlements are represented as live. See [Pricing, Licensing, and Commercial Availability](docs/PRICING.md).

## Documentation

| Document | Purpose |
|---|---|
| [Documentation index](docs/README.md) | Start here; complete documentation map. |
| [Architecture](docs/ARCHITECTURE.md) | Components, request flow, and trust boundaries. |
| [API guide](docs/API.md) | Core routes, authentication, and examples. |
| [Deployment guide](docs/DEPLOYMENT.md) | Local and Render deployment guidance. |
| [Security & data handling](docs/SECURITY_AND_DATA_HANDLING.md) | Threat boundaries, secrets, audit, and retention cautions. |
| [Governance & assurance](docs/GOVERNANCE_AND_ASSURANCE.md) | Evidence states and regulatory scope boundaries. |
| [Operations runbook](docs/OPERATIONS.md) | Health, readiness, incident triage, and release checks. |
| [Pricing proposal](docs/PRICING.md) | Proposed tiers, pilot scope, licensing, and commercial assumptions. |
| [Inquiry privacy](docs/INQUIRY_PRIVACY.md) | Inquiry form data, access, and retention notice. |
| [Contributing](CONTRIBUTING.md) | Change, test, and review requirements. |
| [Security policy](SECURITY.md) | Vulnerability reporting and security notes. |
| [Changelog](CHANGELOG.md) | Version history. |
| [Release notes 2.4.3](docs/RELEASE_NOTES_v2.4.3.md) | Active production patch summary and verification record. |
| [License](LICENSE) | Apache License 2.0. |
| [Trademark notes](TRADEMARKS.md) | Product-name and brand-use boundaries. |


## Public beta deployment boundary

The Public beta is a separate, mock-provider-only interface. Every non-local deployment, including staging, requires shared Redis-backed sessions and the required origin/TLS settings. Process-local ephemeral sessions are not supported for the public beta; `LTA_PUBLIC_BETA_EPHEMERAL_SESSIONS` causes startup to fail so stale staging configuration cannot weaken session isolation. The beta uses:

- `LTA_REDIS_URL`: TLS-protected `rediss://` connection URL used for shared session storage and the existing shared rate limiter. Plaintext `redis://` URLs are rejected by the Public beta session store. Keep the value in the deployment secret store; never commit it.
- `LTA_PUBLIC_BETA_ALLOWED_ORIGINS`: comma-separated exact browser origins, including scheme and optional port (for example, `https://beta.example.com`). Do not use wildcards.
- `LTA_PUBLIC_BETA_BOOTSTRAP_KEY`: high-entropy, one-time-to-the-operator bootstrap credential used to exchange for a short-lived browser session. Store it as a secret and rotate it if exposed.

The session cookie is HttpOnly, SameSite=Strict, and Secure outside local development. Sessions expire after 30 minutes, are capped at 256 active sessions, and are stored in Redis with hashed session identifiers. Redis unavailability fails closed; an enabled Public beta refuses startup if Redis cannot be reached. Configure the ASGI server/proxy chain to establish the request scheme only from a trusted proxy; the application does not treat a raw client-supplied `X-Forwarded-Proto` header as proof of HTTPS.

Do not use a preview URL as a beta-ready link until the isolated deployment, cookie/TLS behavior, Redis persistence, and end-to-end policy/audit checks have been verified. The Public beta currently uses the mock provider only; it is not a production AI chat service.

## Project links

- Website: https://truvell.live/
- API: https://api.truvell.live/
- Repository: https://github.com/stickneycorey1-source/Lucid-Truth-Audit-
- Releases: https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases
- Agent Ready scan: https://agent-ready.dev/scan/MgmCQxNLDF

The Agent Ready badge is served by a third-party service. Displaying it may cause a request to that service; review its privacy terms if this matters to your environment.

## License

The repository currently includes the [Apache License, Version 2.0](LICENSE). That license applies to the covered Work as distributed with its notices; it does not grant rights to use Truvell or Lucid Tech trademarks. Review third-party notices and the trademark notes before redistribution or commercial deployment.
