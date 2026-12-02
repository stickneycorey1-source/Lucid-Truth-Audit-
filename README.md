# Lucid-Truth-Audit v2.4.0

**Fail-Closed Enterprise AI Security, PII Redaction & Cryptographic Audit Gateway**

[![Python](https://img.shields.io/badge/Python-96.6%25-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2%20Strict-E92063?logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![Pytest](https://img.shields.io/badge/pytest-329%20passed%20%7C%200%20warnings-2ea44f?logo=pytest&logoColor=white)](#verification)
[![Live Smoke](https://img.shields.io/badge/live%20smoke-9%2F9%20passed-2ea44f?logo=render&logoColor=white)](https://lucid-truth-audit.onrender.com/healthz)
[![Red Team](https://img.shields.io/badge/red--team%20%26%20validation-22%2F22%20passed-1f6feb?logo=security&logoColor=white)](#security)
[![Stress Test](https://img.shields.io/badge/stress%20burst-40%2F40%20%7C%200%205xx-00b894)](#verification)
[![Verification](https://img.shields.io/badge/verification-400%2F400%20passed-0969da)](#verification)
[![Zero Retention](https://img.shields.io/badge/raw%20prompt%20retention-zero-6f42c1)](#security)
[![Audit Chain](https://img.shields.io/badge/audit-SHA--256%20%2B%20HMAC-7c3aed)](#security)
[![License](https://img.shields.io/badge/license-Apache%202.0%20%2B%20Commercial-blue)](./LICENSE)

**Live API:** https://lucid-truth-audit.onrender.com/healthz

---

## Overview

Lucid-Truth-Audit (LTA) is an enterprise AI security gateway that protects OpenAI, Anthropic, Gemini, and compatible workflows from prompt injection, PII and secret exposure, unsafe policy actions, and tampering.

It can operate inline before an AI request or asynchronously alongside existing traffic in shadow mode.

---

## Key Features

- Fail-closed authentication and role-based access
- Prompt-injection detection and Unicode evasion normalization
- PII, PHI, credential, and secret redaction
- FMCSA, HIPAA, PCI-DSS, and enterprise policy packs
- SHA-256 hash-chained audit ledger
- Optional HMAC-SHA256 checkpoints
- Streaming request limits with oversized-body rejection
- OpenAI-compatible guarded chat endpoint
- Zero-latency asynchronous shadow ingestion
- Upstream HTTPS enforcement and private-IP blocking
- Prometheus metrics and verifiable audit exports

---

## Technology

[![Python](https://img.shields.io/badge/Python-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=for-the-badge&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Pydantic](https://img.shields.io/badge/Pydantic-E92063?style=for-the-badge&logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![SQLite](https://img.shields.io/badge/SQLite-003B57?style=for-the-badge&logo=sqlite&logoColor=white)](https://sqlite.org/)
[![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=for-the-badge&logo=postgresql&logoColor=white)](https://www.postgresql.org/)
[![Docker](https://img.shields.io/badge/Docker-2496ED?style=for-the-badge&logo=docker&logoColor=white)](https://www.docker.com/)
[![GitHub Actions](https://img.shields.io/badge/GitHub%20Actions-2088FF?style=for-the-badge&logo=githubactions&logoColor=white)](https://github.com/features/actions)

---

## Verification

| Check | Result |
| :--- | :--- |
| Unit and hardening suite | **329 / 329 passed** |
| Strict warning gate | **0 warnings** |
| Live smoke suite | **9 / 9 passed** |
| Live red-team and validation suite | **22 / 22 passed** |
| Concurrent stress burst | **40 / 40 passed** |
| Stress 5xx errors | **0** |
| Total verification checks | **400 / 400 passed** |
| Static AST verification | **Passed** |
| Cryptographic audit checks | **Passed** |

---

## Security

- Incoming content is transformed into SHA-256 digests rather than persisted as raw prompts.
- AuditLedger records are linked using previous-record hashes.
- Optional HMAC-SHA256 checkpoints provide signed tenant audit events.
- Request bodies are limited to 256 KiB by default.
- Invalid floats, raw bytes, malformed JSON, and oversized requests are rejected deterministically.
- Responses prevent caching and include hardened security headers.
- Provider URLs must use HTTPS and cannot target private or link-local addresses.
- Security reports should be submitted privately through the GitHub Security Advisory process.

See [SECURITY.md](./SECURITY.md) for the complete security architecture and vulnerability reporting process.

---

## API Endpoints

| Method | Endpoint | Purpose |
| :--- | :--- | :--- |
| `GET` | `/healthz` | Liveness |
| `GET` | `/readyz` | Readiness |
| `GET` | `/version` | Active version |
| `GET` | `/v1/policies` | List policy packs |
| `POST` | `/api/v1/guard` | Inspect and guard an AI request |
| `POST` | `/v1/chat/completions` | OpenAI-compatible guarded chat |
| `POST` | `/v1/shadow/ingest` | Async shadow ingestion |
| `GET` | `/v1/audit/verify` | Verify the SHA-256 audit chain |
| `GET` | `/v1/audit/export` | Export the NDJSON audit trail |
| `GET` | `/v1/audit/events` | List tenant HMAC audit events |
| `POST` | `/v1/audit/checkpoint` | Issue an HMAC checkpoint |
| `POST` | `/v1/audit/checkpoint/verify` | Verify an HMAC checkpoint |
| `GET` | `/metrics` | Prometheus metrics |

---

## Quickstart

```bash
git clone https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git
cd Lucid-Truth-Audit-

python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

Generate local secrets:

```bash
export LTA_API_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export LTA_SHADOW_KEY="$LTA_API_KEY"
export AUDIT_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export TRUSTED_PROXY_HOPS="1"
```

Run the service:

```bash
uvicorn lta.app:app --host 0.0.0.0 --port 8000
```

Run the verification suite:

```bash
./scripts/check_release.sh
```

---

## Configuration

| Variable | Required | Default | Description |
| :--- | :--- | :--- | :--- |
| `LTA_API_KEY` | Yes | — | Single-tenant API key |
| `LTA_TENANTS_JSON` | Alternative | — | Multi-tenant key configuration |
| `LTA_SHADOW_KEY` | No | Tenant key | Dedicated shadow-ingest key |
| `AUDIT_HMAC_KEY` | No | Disabled | Enables signed HMAC checkpoints |
| `TRUSTED_PROXY_HOPS` | Recommended | `0` | Trusted reverse-proxy hops |
| `LTA_MAX_BODY_BYTES` | No | `262144` | Maximum streaming body size |
| `LTA_AUDIT_DB_URL` | No | SQLite file | Audit database URL |
| `LTA_DEFAULT_PROVIDER` | No | `mock` | `mock`, `openai`, `anthropic`, or `gemini` |

---

## Policy Packs

| Policy | Target | Regulatory Alignment |
| :--- | :--- | :--- |
| `general_enterprise` | SaaS and internal AI | SOC 2, NIST AI RMF, EU AI Act |
| `logistics_fmcsa` | Freight and dispatch | FMCSA 49 CFR 395 |
| `healthcare_hipaa` | Clinical and intake AI | HIPAA Safe Harbor |
| `finance_pci` | Fintech and payments | PCI-DSS v4.0 |

---

## License

Licensed under the Apache License 2.0 for open-source evaluation.

Commercial enterprise licensing is available separately for private VPC deployment, custom regulatory policy packs, SLAs, and zero-retention shadow pilots.

See [LICENSE](./LICENSE) for details.

---

**Maintained by Corey Allen Stickney / Lucid Tech**