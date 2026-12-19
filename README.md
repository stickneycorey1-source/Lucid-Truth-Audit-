<div align="center">

# TRUVELL AI

### Evidence before assurance. Verification before claims.

**Enterprise AI Security, Governance & Compliance Platform**  
*Lucid-Truth-Audit (LTA) · Production v2.4.2 · Next target v2.5.0 (planned)*

[![Agent Ready](https://agent-ready.dev/api/badge/truvell.live)](https://agent-ready.dev/scan/lsSnenyIho)
[![CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
[![Production](https://img.shields.io/badge/production-v2.4.2-0f766e?style=flat-square)](https://api.truvell.live/version)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Security Policy](https://img.shields.io/badge/security-policy-informational?style=flat-square)](SECURITY.md)
[![Pricing](https://img.shields.io/badge/pricing-proposal_only-lightgrey?style=flat-square)](docs/PRICING.md)
[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

[Website](https://truvell.live/) · [API](https://api.truvell.live/) · [Repository](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-) · [Documentation index](docs/README.md)

</div>

---

## Product

**Truvell AI** is the product built on **Lucid-Truth-Audit (LTA)**, an API gateway and governance engine for inspecting AI application traffic, applying configurable policy controls, mediating model-provider requests, and recording integrity-oriented audit evidence.

Truvell is built around a straightforward principle:

> Security and compliance claims should be traceable to a specific implementation, configuration, test, and deployment—not merely asserted.

### Release status

- **Current production version:** 2.4.2
- **Current production commit:** 17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d
- **Production environment:** [api.truvell.live](https://api.truvell.live/)
- **Next planned release target:** 2.5.0 — planned security/evidence integration work; not yet released.
- **Release state:** v2.4.2 is deployed on Render. v2.5.0 remains a planning target; its scope is not released.

The recorded Render deployment for v2.4.2 is live on commit 17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d. Six GitHub Actions workflows were reported successful for this commit. Post-deployment HTTP verification of /healthz, /readyz, and /version has not been performed in this release record; deployment status is not a substitute for runtime verification.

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
| Audit evidence | Append-oriented audit records, chain verification, and HMAC audit/checkpoint facilities when configured. |
| Shadow ingestion | Separate shadow event ingestion path, distinct from active request enforcement. |
| Operations | Health, readiness, version, metrics, dashboard, and simulator surfaces. |

Feature availability and effectiveness depend on the deployed configuration, tenant assignment, provider, and connected dependencies. A policy-pack name is not proof of legal compliance or certification.

## At a glance

| Question | Answer |
|---|---|
| What is Truvell? | An application-layer AI gateway and governance control plane built around Lucid-Truth-Audit. |
| Who is it for? | Teams building AI-enabled applications that need configurable request controls, tenant separation, and traceable audit evidence. |
| Where does it sit? | Between an application and its configured model provider, with a separate path for shadow-event ingestion. |
| What does it provide? | Policy evaluation, supported input/output checks, provider mediation, audit records, and operational endpoints. |
| What does it not replace? | Model safety research, identity and access-management platforms, legal advice, human oversight, provider contracts, or a conformity assessment. |
| How should it be evaluated? | Against the exact release, configuration, policy pack, provider, dependencies, and test evidence intended for deployment. |

## How a governed request flows

1. **Authenticate the tenant.** Resolve the configured tenant principal and role; reject requests that fail authentication or authorization.
2. **Validate and normalize.** Enforce request constraints and apply supported canonicalization to security-sensitive input.
3. **Evaluate policy.** Apply the selected policy pack and configured input controls.
4. **Mediate the provider call.** Forward an allowed request through the configured provider adapter.
5. **Inspect the response.** Apply configured output-boundary checks before returning the response.
6. **Record evidence.** Append the applicable audit event and expose protected verification/operations interfaces.

This is a conceptual sequence, not a guarantee that every route traverses every stage. The shadow-ingestion route is separate and must not be interpreted as a live enforcement decision. See [Architecture](docs/ARCHITECTURE.md) for trust boundaries and implementation limits.

## Security properties and limits

Truvell is intended to provide configurable, application-layer defense in depth. Its controls are bounded by implementation, policy configuration, deployment, provider behavior, and the quality of the evidence available.

- **Tenant isolation is configuration-dependent.** Review tenant credentials, role assignments, policy-pack selection, rate limits, and administrative access for each deployment.
- **Detection is not prevention of every attack.** Pattern-based and normalization-based checks can miss novel, context-dependent, or adversarial inputs and can produce false positives.
- **Audit integrity is not event truth.** Hash chains and HMACs can help detect unauthorized modification of recorded evidence; they do not prove that an event was true, complete, authoritative, or legally sufficient.
- **Provider behavior is outside the gateway's sole control.** Retention, training use, region, subprocessors, and provider-side logging depend on provider settings and contracts.
- **Zero retention is not assumed.** Application, platform, proxy, observability, provider, backup, and client-side retention must be assessed separately.
- **Framework mapping is not certification.** Policy-pack names and documentation do not establish compliance with HIPAA, PCI DSS, the EU AI Act, GDPR, ISO/IEC 42001, or any other regime.

For deployment decisions, use the [Security & data handling](docs/SECURITY_AND_DATA_HANDLING.md), [Governance & assurance](docs/GOVERNANCE_AND_ASSURANCE.md), and [Operations runbook](docs/OPERATIONS.md) documents together.

## Evidence and verification discipline

Use the following distinctions when evaluating Truvell:

| Evidence state | Meaning |
|---|---|
| Implemented | The behavior exists in the source for the identified commit. |
| Tested | Automated or manual tests exercise the behavior; record the test suite and result. |
| Deployed | The hosting platform reports that the identified commit is live. |
| Runtime-verified | Authorized checks against the deployed service confirm the expected behavior at the time tested. |
| Independently assessed | A qualified external party has completed and documented an assessment with a defined scope. |

These states are not interchangeable. A green CI run does not prove production behavior; a live deployment does not prove security; and a successful integrity check does not prove the truth of the underlying event.

For a meaningful evaluation, record the exact commit and runtime version, Python version, tenant/policy configuration, provider and dependency profile, test data classification, expected outcomes, actual results, and date. Use synthetic data unless the deployment has been approved for the data being tested.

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
| /healthz | GET / HEAD | Liveness and version response. |
| /readyz | GET / HEAD | Dependency readiness response. |
| /version | GET | Runtime commit and environment. |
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
| [Release record 2.4.2](docs/RELEASE_NOTES_v2.4.2.md) | Production release scope, deployment evidence, and verification boundary. |
| [Signed evaluator evidence (v2.5.0 candidate)](docs/signed-evidence.md) | Draft signed-receipt API, replay protection, HMAC linkage, and assurance boundaries; not deployed. |
| [License](LICENSE) | Apache License 2.0. |
| [Trademark notes](TRADEMARKS.md) | Product-name and brand-use boundaries. |

## Project links

- Website: https://truvell.live/
- API: https://api.truvell.live/
- Repository: https://github.com/stickneycorey1-source/Lucid-Truth-Audit-
- Releases: https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases
- Agent Ready scan: https://agent-ready.dev/scan/MgmCQxNLDF

## License

The repository currently includes the [Apache License, Version 2.0](LICENSE). That license applies to the covered Work as distributed with its notices; it does not grant rights to use Truvell or Lucid Tech trademarks. Review third-party notices and the trademark notes before redistribution or commercial deployment.
