# Lucid-Truth-Audit (LTA)

[![CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml)
[![Security & Audit Tests](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/security-suite.yml)
[![CodeQL](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/codeql.yml)
[![Live API](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Fhealthz&label=API%20health)](https://lucid-truth-audit.onrender.com/healthz)
[![Last Commit](https://img.shields.io/github/last-commit/stickneycorey1-source/Lucid-Truth-Audit-/main)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/commits/main)
[![License](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](./LICENSE)
[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776ab?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Pydantic%20v2-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Docker](https://img.shields.io/badge/Container-Docker-2496ed?logo=docker&logoColor=white)](https://www.docker.com/)

**An evidence-oriented security and governance gateway for applications that use large language models.**

Lucid-Truth-Audit (LTA) is a FastAPI service designed to place deterministic security controls, tenant-aware governance records, and verifiable audit evidence around LLM application traffic. It provides a guarded API path, an OpenAI-compatible chat-completions proxy, shadow-ingestion support, and administrative audit interfaces.

- **Public website:** https://lucid-truth-audit.onrender.com
- **Governance dashboard:** https://lucid-truth-audit.onrender.com/dashboard (API key required for data)
- **API health:** https://lucid-truth-audit.onrender.com/healthz
- **Readiness:** https://lucid-truth-audit.onrender.com/readyz
- **API reference:** [docs/API_REFERENCE.md](docs/API_REFERENCE.md)
- **Interactive API documentation:** disabled in production by default
- **Security policy:** [SECURITY.md](SECURITY.md)
- **Issues and feature requests:** [GitHub Issues](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues)

---

## What LTA provides

### Runtime security gateway

- API-key authentication and role-based administrative controls.
- Strict request validation using Pydantic v2 models.
- Input normalization and detection for suspicious Unicode, encoding, and prompt-injection patterns.
- Policy-pack evaluation and request-level guard decisions.
- Output-boundary checks and configured redaction controls.
- Request identifiers and defensive HTTP response headers.
- Rate limiting and upstream-provider boundary controls.

### Audit and evidence

- SHA-256-linked audit records with chain-verification support.
- Optional HMAC-based audit events and signed checkpoint workflows when configured.
- Administrative audit verification and NDJSON export endpoints.
- Shadow-ingestion mode designed to record request evidence without retaining the raw prompt; callers should validate the returned response and deployment configuration.
- Governance events associated with tenant-scoped governance operations.

A hash or signature can help establish whether recorded bytes have changed. It does not, by itself, establish that the original information was true, complete, legally authoritative, or correctly interpreted.

### AI governance register

The governance subsystem provides:

- Tenant-scoped AI-system records and version history.
- A requirements catalogue interface with release-aware requirement records.
- Tenant-scoped applicability assessments linked to systems and requirements.
- Append-only assessment history and supersession rather than silent overwriting.
- Schema-version checks designed to fail closed when governance storage is missing, malformed, duplicated, or unsupported.

The requirements catalogue is a controlled data source. Do not assume that a legal requirement is present, current, or reviewed merely because the API supports catalogue records. Catalogue content must be sourced, version-pinned, and reviewed before being relied upon.

---

## Request path

```mermaid
flowchart TD
    A[Client request] --> B[Authentication and rate limiting]
    B -->|Rejected| X[Reject request]
    B -->|Accepted| C[Strict schema validation]
    C --> D[Input normalization and policy checks]
    D -->|Blocked| Y[Block and record security event]
    D -->|Allowed| E[Configured provider or guarded processing]
    E --> F[Output validation and redaction]
    F --> G[Audit record and response]
```

The exact processing path depends on the endpoint and deployment configuration. A successful guard decision is not a guarantee that an upstream model response is factually correct or safe for every downstream use.

---

## API overview

All paths are relative to the service base URL.

| Method | Endpoint | Purpose | Access |
|---|---|---|---|
| GET | `/healthz` | Liveness status | Public |
| GET | `/readyz` | Dependency and readiness status | Public |
| GET | `/v1/policies` | Active tenant policy information | Authenticated |
| POST | `/api/v1/guard` | Validate and process a guarded input | Authenticated |
| POST | `/v1/chat/completions` | OpenAI-compatible chat-completions proxy | Authenticated |
| POST | `/v1/shadow/ingest` | Shadow-mode evidence ingestion | Authenticated |
| GET | `/v1/audit/verify` | Verify the audit hash chain | Admin |
| GET | `/v1/audit/export` | Export audit records as NDJSON | Admin |
| GET | `/metrics` | Prometheus metrics | Admin |

### Governance API

| Method | Endpoint | Purpose |
|---|---|---|
| POST | `/api/v1/governance/systems` | Create a tenant-owned AI-system record |
| GET | `/api/v1/governance/systems` | List the authenticated tenant's systems |
| GET | `/api/v1/governance/systems/{system_id}` | Retrieve a tenant-owned system |
| GET | `/api/v1/governance/systems/{system_id}/versions` | List system versions |
| PATCH | `/api/v1/governance/systems/{system_id}` | Update permitted system metadata |
| POST | `/api/v1/governance/systems/{system_id}/versions` | Add a system version |
| GET | `/api/v1/governance/requirements` | List available requirement records |
| GET | `/api/v1/governance/requirements/{requirement_id}` | Retrieve a requirement record |
| POST | `/api/v1/governance/systems/{system_id}/requirements` | Append an applicability assessment |
| GET | `/api/v1/governance/systems/{system_id}/requirements` | List assessments for a system |
| GET | `/api/v1/governance/requirement-assessments/{assessment_id}` | Retrieve an assessment |

Authentication is based on configured API-key principals. An API-key principal is not proof of a named natural person's identity, professional competence, or independent legal review. Tenant ownership is derived from authenticated credentials, not trusted request-body tenant identifiers.

For request schemas, response models, and current details, use the [interactive API documentation](https://lucid-truth-audit.onrender.com/docs) and [API reference](docs/API_REFERENCE.md).

---

## Quickstart

### Requirements

- Python 3.11 or 3.12
- Git
- A supported environment for the configured storage and provider integrations

### Install and run tests

```bash
git clone https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git
cd Lucid-Truth-Audit-

python -m venv .venv
source .venv/bin/activate

python -m pip install --upgrade pip
pip install -r requirements.txt

pytest -q
```

### Start the API

Use the repository's documented application entry point:

```bash
uvicorn lta.app:app --host 127.0.0.1 --port 8000
```

Then open http://127.0.0.1:8000/docs.

If your deployment uses a different application factory or start command, follow the service configuration for that environment.

### Authentication

Configure tenant and administrative credentials through the deployment environment. Do not commit API keys, HMAC secrets, provider credentials, or production database credentials to source control.

Example request shape for the guard endpoint:

```bash
curl -X POST http://127.0.0.1:8000/api/v1/guard \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $LTA_API_KEY" \
  -d '{"model_input":"Review this request against the configured policy."}'
```

The server must be configured with the corresponding credential and policy settings before authenticated requests can succeed. See the deployment configuration and [API reference](docs/API_REFERENCE.md).

---

## CI and security checks

The repository includes GitHub Actions workflows for:

- **CI:** dependency audit, automated tests, coverage threshold, Docker image build, and endpoint-gap tests.
- **Security & Audit Test Suite:** focused security, redaction, API, and regression tests.
- **CodeQL Advanced:** static analysis for configured languages, including Python, JavaScript/TypeScript, and GitHub Actions.
- **Manual smoke test:** an operator-triggered workflow for checking a configured deployment.

The badges above report workflow status from GitHub Actions. A passing workflow is evidence about the checks that ran on that commit; it is not proof that every possible vulnerability, deployment condition, or production behavior has been tested.

---

## Regulatory and standards context

LTA is designed to support technical governance and security evidence that may be relevant to an organization's AI risk-management processes. Its controls can be mapped by an organization to selected topics in frameworks such as:

- EU Artificial Intelligence Act (Regulation (EU) 2024/1689)
- NIST AI Risk Management Framework
- ISO/IEC 42001
- OWASP Top 10 for Large Language Model Applications

**No conformity or certification claim:** LTA does not independently determine whether an AI system is high-risk, whether a legal obligation applies, or whether an organization complies with the EU AI Act, ISO/IEC 42001, or another framework. It does not provide legal advice or issue conformity assessments. Applicability records are governance records, not proof that a control is implemented or effective. Organizations remain responsible for legal analysis, evidence quality, human oversight, and any required conformity assessment.

---

## Operational and security notes

- Use TLS for public deployments and protect administrative credentials.
- Keep secrets in the hosting platform's secret manager or environment configuration.
- Back up persistent audit and governance databases before upgrades or migrations.
- Test migrations and recovery procedures outside production before release.
- Restrict audit export, checkpoint, metrics, and administrative operations to authorized principals.
- Treat logs, audit exports, and governance records as potentially sensitive operational data.
- Review provider configuration and outbound network restrictions before enabling external model calls.
- Do not treat a valid hash chain as protection against every privileged database or infrastructure attacker.

Report suspected vulnerabilities privately according to [SECURITY.md](SECURITY.md), rather than posting exploit details in a public issue.

---

## Project status

LTA is an actively developed software project. Features, endpoint contracts, policy packs, and deployment requirements can change. Consult the current source, CI results, API documentation, and release history before using it in a production or regulated workflow.

## License

This project is distributed under the Apache License 2.0, subject to the terms in [LICENSE](LICENSE). The repository also contains a commercial enterprise licensing notice. Review the complete license file before redistribution or commercial deployment.
