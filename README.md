# Lucid-Truth-Audit (LTA)

[![CI Pipeline](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml)
[![Live API](https://img.shields.io/website?url=https%3A%2F%2Flucid-truth-audit.onrender.com%2Fhealthz&up_message=Render%20Active&down_message=Offline&label=Live%20Endpoint&logo=fastapi&logoColor=white&color=38bdf8)](https://lucid-truth-audit.onrender.com/docs)
[![Release](https://img.shields.io/badge/Version-v2.4.1-0f172a?style=flat&logo=semanticrelease&logoColor=white)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases)
[![Last Commit](https://img.shields.io/github/last-commit/stickneycorey1-source/Lucid-Truth-Audit-?style=flat&logo=github&color=334155)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/commits/main)
[![License](https://img.shields.io/badge/License-Proprietary_(Evaluation_Only)-dc2626?style=flat)](./LICENSE)

[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776ab?style=flat&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?style=flat&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Pydantic](https://img.shields.io/badge/Pydantic-v2_Strict-e92063?style=flat&logo=pydantic&logoColor=white)](https://docs.pydantic.dev/latest/)
[![Pytest](https://img.shields.io/badge/Pytest-Hardening_Suite-10b981?style=flat&logo=pytest&logoColor=white)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
[![Docker VPC](https://img.shields.io/badge/Deployment-Docker_VPC_%7C_BYO--LLM-2496ed?style=flat&logo=docker&logoColor=white)](https://www.docker.com/)

[![Audit Ledger](https://img.shields.io/badge/Audit_Ledger-SHA--256_Hash_Chain-7c3aed?style=flat&logo=letsencrypt&logoColor=white)](https://lucid-truth-audit.onrender.com/v1/audit/verify)
[![Zero Retention](https://img.shields.io/badge/Data_Policy-Zero_Raw--Prompt_Retention-059669?style=flat)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-)
[![EU AI Act](https://img.shields.io/badge/EU_AI_Act-Art._9_%7C_12_%7C_15-6366f1?style=flat)](https://artificialintelligenceact.eu/)
[![ISO 42001](https://img.shields.io/badge/ISO%2FIEC-42001_Aligned-4f46e5?style=flat)](https://www.iso.org/standard/81230.html)
[![NIST AI RMF](https://img.shields.io/badge/NIST-AI_RMF_1.0-1d4ed8?style=flat)](https://www.nist.gov/itl/ai-risk-management-framework)
[![OWASP LLM](https://img.shields.io/badge/OWASP-LLM_Top_10-ea580c?style=flat&logo=owasp&logoColor=white)](https://owasp.org/www-project-top-10-for-large-language-model-applications/)
[![Open in Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/drive/16CiLbuL5_bBpIBlHTPYi_Cp1-ouzVs74)

**Fail-Closed Enterprise AI Security, Deterministic Compliance, and Cryptographic Audit Gateway for Production LLM APIs.**

Lucid-Truth-Audit (LTA) wraps LLM endpoints in a defense-in-depth FastAPI and Pydantic v2 strict gateway. Every request passes through fail-closed authentication, Unicode/encoding canonicalization, structural prompt isolation, deterministic vertical policy checks (including FMCSA logistics controls), and output boundary validation—producing a tamper-evident **SHA-256 / HMAC hash-chained audit ledger** with zero raw-prompt retention.

* **Live API & Swagger Docs:** [https://lucid-truth-audit.onrender.com/docs](https://lucid-truth-audit.onrender.com/docs)
* **GitHub Repository:** [https://github.com/stickneycorey1-source/Lucid-Truth-Audit-](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-)
* **Repository Insights:** [Pulse](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/pulse) · [Commit Activity](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/graphs/commit-activity) · [Code Frequency](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/graphs/code-frequency)
* **Enterprise Shadow Pilot:** 30-day zero-retention shadow deployment available via [GitHub Issues](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues).

---

## Defense-in-Depth Architecture

```mermaid
flowchart TD
    A[Incoming Request] --> B{1. Fail-Closed Auth & Rate Limit}
    B -->|Missing / Invalid Key| C[403 Forbidden]
    B -->|Unconfigured Secret| D[500 Fail-Closed]
    B -->|Valid Tenant Key| E{2. Pydantic v2 Strict Schema}
    E -->|extra='forbid' Violation| F[422 Unprocessable Entity]
    E -->|Valid Payload| G{3. Canonicalization & Guardrails}
    G -->|BiDi / Homoglyph / Base64 / Hex / Policy Block| H[400 Bad Request]
    G -->|Clean Input| I[4. XML Sandwich Isolation & BYO-LLM]
    I --> J{5. Output Boundary & PII Validator}
    J -->|Leak Detected| K[500 Output Rejected]
    J -->|Validated| L[200 OK + SHA-256 Audit Ledger Entry]
```

---

## Request & Audit Ledger Flow

```mermaid
sequenceDiagram
    participant Client
    participant Gateway as LTA FastAPI Gateway
    participant Policy as Normalizer & Policy Engine
    participant LLM as Upstream BYO-LLM
    participant Ledger as SHA-256 Audit Ledger

    Client->>Gateway: POST /api/v1/guard (x-api-key)
    Gateway->>Policy: Canonicalize (BiDi, Homoglyph, Base64/Hex)
    alt Blocked Input
        Policy-->>Ledger: Append security.input_blocked hash
        Gateway-->>Client: 400 Bad Request
    else Valid Input
        Policy->>LLM: XML <user_input> Isolated Prompt
        LLM-->>Gateway: Model Output
        Gateway->>Policy: Output Boundary & PII Redaction Check
        Policy-->>Ledger: Append SHA-256 Chained Record (Zero Raw Prompt)
        Gateway-->>Client: 200 OK + Redacted Payload & Receipt
    end
```

---

## API Endpoints

| Endpoint | Method | Purpose | Auth Required |
| :--- | :--- | :--- | :--- |
| `/healthz` | `GET` | Liveness probe | No |
| `/readyz` | `GET` | Readiness & config check | No |
| `/api/v1/guard` | `POST` | Fail-closed inline LLM guardrail gateway | `x-api-key` |
| `/v1/shadow/ingest` | `POST` | Zero-retention 30-day shadow pilot ingestion | `x-api-key` |
| `/v1/audit/verify` | `GET` | Verify cryptographic SHA-256 audit chain integrity | `x-api-key` |

### `POST /api/v1/guard` Contract

```json
{
  "model_input": "Validate FMCSA Hours of Service compliance for this dispatch."
}
```

| HTTP Status | Trigger Condition | Structured Audit Event |
| :--- | :--- | :--- |
| **`200 OK`** | Input clears canonicalization & output passes Pydantic v2 validation | Clean execution + chained receipt |
| **`400 Bad Request`** | Prompt injection, BiDi/zero-width, homoglyph, Base64/Hex, or policy violation | `security.input_blocked` |
| **`403 Forbidden`** | Missing or invalid `x-api-key` header | `security.authentication_rejected` |
| **`422 Unprocessable`** | Unexpected JSON keys (`extra="forbid"`) or malformed types | Schema validation failure |
| **`500 Internal Error`** | Unconfigured server secret (fail-closed) or output leak intercepted | `security.configuration_error` / `security.output_rejected` |

---

## Regulatory & Compliance Alignment

| Framework | Controls Covered |
| :--- | :--- |
| **EU AI Act (2024/1689)** | Art. 9 (Risk Management), Art. 12 (Automated Record-Keeping), Art. 15 (Robustness & Cybersecurity) |
| **ISO/IEC 42001** | AI Management System risk controls and verifiable evidence trails |
| **NIST AI RMF 1.0** | Govern, Map, Measure, and Manage runtime enforcement |
| **OWASP LLM Top 10** | Prompt Injection (LLM01), Sensitive Information Disclosure (LLM02), Improper Output Handling (LLM05) |

---

## Quickstart (Local & Termux)

```bash
git clone [https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git)
cd Lucid-Truth-Audit-
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
pytest --cov=lta --cov-branch
```

---

## License

Copyright © 2026 Corey Allen Stickney / Lucid Tech. **All Rights Reserved — Proprietary (Evaluation Only).** See [LICENSE](./LICENSE) for terms.
