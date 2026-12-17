<div align="center">

# TRUVELL

### Evidence before assurance. Verification before claims.

**Enterprise AI Security & Compliance Gateway**  
*Lucid-Truth-Audit (LTA) · Production Release 2.4.1*

[![Agent Ready](https://agent-ready.dev/api/badge/truvell.live)](https://agent-ready.dev/scan/MgmCQxNLDF)
[![CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
[![Release](https://img.shields.io/badge/release-v2.4.1-0f766e?style=flat-square)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases)
[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/API-FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)

[Website](https://truvell.live/) · [API](https://api.truvell.live/) · [API Docs](https://api.truvell.live/docs) · [GitHub](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-)

</div>

---

## What is Truvell?

**Truvell** is the product identity for **Lucid-Truth-Audit (LTA)**, an API gateway and governance layer designed to inspect AI application traffic, apply configurable policy controls, and produce integrity-oriented audit evidence.

Truvell is built around a simple operating principle:

> A security or compliance claim should be traceable to a specific implementation, configuration, test, and deployment—not merely asserted.

The gateway provides request inspection and policy evaluation interfaces, provider mediation, tenant-aware authentication, audit recording, readiness checks, and a separate shadow-ingestion path. Its controls are intended to help engineering and governance teams make AI application behavior more observable and accountable.

**Current production release:** `2.4.1`  
**Production deployment commit:** `097b33f8cce5f61af000c83743de3187f733b886`  
**Production service:** [api.truvell.live](https://api.truvell.live/) · [Render service](https://lucid-truth-audit.onrender.com/)

## Release 2.4.1

Release 2.4.1 includes the signed evaluator-receipt verification foundation and its security hardening.

- Adds an isolated Ed25519 signed evaluator-receipt verifier.
- Strengthens trust-bundle validation and binds receipt issuers to trusted keys.
- Enforces strict canonical Base64URL and RFC 3339 timestamp validation.
- Rejects duplicate JSON keys and malformed or ambiguous serialized inputs.
- Adds adversarial test coverage for receipt verification and key-validity semantics.
- Records a 32-case evidence crosswalk and explicit assurance boundaries.
- Updates cryptographic dependencies to maintained versions within the declared constraints.

The project team reported that the five signed-receipt SDK scenarios passed and that the cumulative QA submission met all 35 exit criteria. This is a project-reported QA result; it is not represented as an independent third-party certification.

### Important scope boundaries

The signed-receipt verifier is a standalone verification component in this release. It is **not yet integrated into evidence ingestion or offline export**. Trust-bundle provisioning and shared replay coordination across independent hosts are not claimed as delivered capabilities. The 32-case crosswalk maps evidence; it is not, by itself, proof that every mapped scenario was executed.

## Architecture at a glance

```mermaid
flowchart LR
    Caller[AI application / client] --> Gateway[Truvell API gateway]
    Gateway --> Auth[Tenant authentication]
    Auth --> Inspect[Input normalization and inspection]
    Inspect --> Policy[Policy evaluation]
    Policy --> Provider[Configured model provider]
    Provider --> Output[Output inspection and redaction]
    Output --> Response[Governed response]
    Gateway --> Audit[Audit ledger and integrity evidence]
    Shadow[Shadow event client] -.-> ShadowAPI[Shadow ingestion]
    ShadowAPI -.-> Audit
    Receipt[Signed evaluator receipt] --> Verifier[Isolated Ed25519 verifier]
```

The gateway request path and shadow-ingestion path have distinct purposes. Shadow ingestion is an observation/evaluation interface; it must not be interpreted as an enforcement decision on the active request path. The signed evaluator-receipt verifier is a separate component and is not represented as wired into the gateway pipeline.

## Core capabilities

| Area | Capability |
|---|---|
| API gateway | FastAPI service with OpenAI-compatible chat-completion routing and a guard interface |
| Tenant security | Tenant-aware API-key authentication and role-separated access paths |
| Input controls | Input normalization, policy evaluation, and supported sensitive-data detection/redaction |
| Output controls | Output evaluation and configured post-processing/redaction |
| Policy packs | Configurable policy catalogue, including general enterprise, finance/PCI, healthcare/HIPAA, and logistics/FMCSA policy domains where present in the deployment |
| Provider mediation | Configurable upstream model-provider adapters and mock/test provider support |
| Audit evidence | Append-oriented audit records, integrity verification, and HMAC audit facilities when configured |
| Shadow mode | Separate ingestion path designed to avoid retaining raw prompt content in the shadow audit record |
| Signed receipts | Standalone Ed25519 receipt verification component |
| Operations | Health, readiness, version, API documentation, and metrics endpoints |

Feature presence, policy coverage, and control effectiveness must be assessed against the deployed configuration and current source. A capability description is not a guarantee that every policy is enabled for every tenant or request.

## API endpoints

The following endpoints are implemented in the application. Authentication requirements vary by route.

| Endpoint | Method | Purpose |
|---|---:|---|
| `/v1/chat/completions` | POST | Tenant-authenticated chat-completion gateway |
| `/api/v1/guard` | POST | Guard/inspection interface |
| `/v1/shadow/ingest` | POST | Shadow event ingestion |
| `/v1/policies` | GET | Authenticated policy catalogue |
| `/v1/audit/verify` | GET | Admin audit-chain verification |
| `/v1/audit/export` | GET | Admin audit export |
| `/v1/audit/storage/diagnostics` | GET | Admin storage and integrity diagnostics |
| `/v1/audit/events` | GET | Tenant-scoped HMAC audit events |
| `/v1/audit/checkpoint` | POST | Create an HMAC audit checkpoint |
| `/v1/audit/checkpoint/verify` | POST | Verify an HMAC audit checkpoint |
| `/healthz` | GET / HEAD | Liveness/health response |
| `/readyz` | GET / HEAD | Dependency and readiness response |
| `/version` | GET | Runtime commit and environment |
| `/metrics` | GET | Admin metrics endpoint |
| `/docs` | GET | Interactive OpenAPI documentation |

### Production verification

At release verification, the production service returned:

- `/healthz`: `status=ok`, version `2.4.1`, four policy packs loaded.
- `/readyz`: `ready=true`; database, ledger, HMAC audit, and rate-limiter checks reported healthy; shared rate limiting reported enabled.
- `/version`: commit prefix `097b33f`, environment `production`.

These are point-in-time observations, not a service-level availability guarantee or a substitute for continuous monitoring.

## Quick start

### Requirements

- Python 3.11 or 3.12
- Git
- A supported database/audit backend and rate-limiter backend for the deployment profile
- Provider credentials only when using a live upstream provider

### Run locally

```bash
git clone https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git
cd Lucid-Truth-Audit-
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn lta.app:app --host 127.0.0.1 --port 8000
```

OpenAPI documentation is available at `http://127.0.0.1:8000/docs`. The service configuration is environment-driven; review the settings and tenant configuration code before exposing a local instance or connecting production data. Do not put secrets in source control, issue comments, screenshots, or test fixtures.

### Run tests

```bash
pytest
```

For a deployment or security review, also run the repository's CI workflows and dependency/security checks. Record the exact commit, Python version, configuration profile, test command, and result. A local test pass does not establish production readiness by itself.

## Security model and data handling

Truvell uses tenant-aware authentication, role-separated routes, bounded request validation, configurable policy evaluation, and audit-integrity mechanisms. Production behavior depends on the actual environment configuration and connected services.

Important engineering principles:

- Keep credentials and signing keys in a managed secret store; never commit them.
- Use least-privilege tenant roles and rotate credentials through an approved operational process.
- Treat upstream provider responses, caller metadata, and retrieved content as untrusted input.
- Keep shadow telemetry separate from active enforcement decisions.
- Verify audit integrity using the protected administrative interfaces.
- Test failure behavior for unavailable databases, HMAC audit storage, and rate-limiter backends.
- Pin reviews and test evidence to immutable commit identifiers.

**Data-handling caution:** Do not send personal, confidential, regulated, or production data to an evaluation or development deployment unless its data flows, retention behavior, access controls, contractual terms, and legal basis have been reviewed for that use. “Zero retention” is a scoped design property, not a blanket claim about every provider, log, deployment, or integration.

See [SECURITY.md](SECURITY.md) for the repository's security notes and [GitHub Security Advisories](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security) for coordinated disclosure.

## Evidence and assurance labels

Truvell distinguishes evidence states so claims do not exceed what has been demonstrated.

| Label | Interpretation |
|---|---|
| **VERIFIED** | The referenced evidence was directly inspected or the stated check was reproduced for the specified scope. |
| **REPORTED** | A person or system supplied the result; independent reproduction is not established. |
| **UNVERIFIED** | Available evidence is insufficient to support the claim. |
| **PLANNED** | Proposed work; not represented as implemented. |
| **OUTSTANDING** | A known issue, review, or validation remains incomplete. |

A passing CI run demonstrates that the configured checks passed for a particular revision. It does not prove the absence of vulnerabilities. Cryptographic integrity can help detect modification of recorded evidence; it does not prove that the original evidence was true, complete, authoritative, or lawfully collected.

## AI governance and regulatory context

The project is designed to support technical governance activities that may be relevant to:

- EU Artificial Intelligence Act (EU AI Act)
- NIST AI Risk Management Framework
- ISO/IEC 42001
- OWASP Top 10 for LLM Applications
- GDPR
- HIPAA, where applicable
- PCI DSS, where applicable
- FMCSA-related logistics workflows, where applicable

These references describe areas for engineering consideration and potential control mapping. They are **not certifications, legal opinions, attestations, or proof of compliance**. Applicability and conformity depend on the organization, system classification, intended purpose, data, jurisdiction, deployment, evidence, and qualified legal/compliance assessment.

## Agent readiness

[![Agent Ready](https://agent-ready.dev/api/badge/truvell.live)](https://agent-ready.dev/scan/MgmCQxNLDF)

The Agent Ready scan measures aspects of website discoverability and agent accessibility. It is not a security assessment, penetration test, AI safety evaluation, regulatory audit, or certification.

- [Truvell website scan](https://agent-ready.dev/scan/MgmCQxNLDF)
- [API service scan](https://agent-ready.dev/scan/aAoGH4fMw5)

## Contributing

Contributions should include:

1. A clearly scoped problem statement and threat/impact analysis.
2. Reproducible tests for the changed behavior.
3. Documentation for configuration, API, and operational impacts.
4. Evidence tied to the proposed commit.
5. A rollback or mitigation plan for security-sensitive changes.

Security-sensitive changes should pass required automated checks and receive the review required by the repository's branch rules. Do not bypass required protections for convenience.

## Project links

| Resource | URL |
|---|---|
| Product website | https://truvell.live/ |
| Production API | https://api.truvell.live/ |
| API documentation | https://api.truvell.live/docs |
| Health | https://api.truvell.live/healthz |
| Readiness | https://api.truvell.live/readyz |
| Version | https://api.truvell.live/version |
| Repository | https://github.com/stickneycorey1-source/Lucid-Truth-Audit- |
| Releases | https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases |
| Security policy | https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/SECURITY.md |

## License and project identity

**Truvell** is the external product identity. **Lucid-Truth-Audit (LTA)** is the underlying engineering and governance project. Review the repository's [LICENSE](LICENSE) and applicable notices before copying, modifying, redistributing, or commercially using the project.
