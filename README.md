<div align="center">

# Truvell — Evidence Before Assurance

**External Product Identity for Lucid-Truth-Audit (LTA)**  
*AI Security, Governance, and Cryptographic Evidence Assurance*

[![Agent Ready](https://agent-ready.dev/api/badge/truvell.live)](https://agent-ready.dev/scan/MgmCQxNLDF)
[![CI Status](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
[![Project Status](https://img.shields.io/badge/Status-Active_Development-blue?style=flat-square)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/)
[![Live Website](https://img.shields.io/badge/Web-truvell.live-0f172a?style=flat-square&logo=vercel&logoColor=white)](https://truvell.live/)
[![API Docs](https://img.shields.io/badge/API_Docs-Swagger_UI-009688?style=flat-square&logo=fastapi&logoColor=white)](https://lucid-truth-audit.onrender.com/docs)
[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)

> *«Evidence before assurance. Verification before claims. Accountability by design.»*

[Project Links](#-project-links) • [Architecture](#-architecture--request-flow) • [API Overview](#-api-overview) • [Evidence Labels](#-assurance-and-evidence-labels) • [Governance](#-ai-governance-and-standards-mapping) • [Agent Readiness](#-agent-readiness)

</div>

---

## Overview

**Truvell** is the external product identity for **Lucid-Truth-Audit (LTA)**, an AI security, governance, and evidence-assurance project.

Our objective is straightforward: make AI system behavior more **transparent, measurable, auditable, and accountable** through verifiable evidence rather than unsupported assurances.

> [!NOTE]
> **Project Status: Active Development.** Features, security controls, test results, and governance mappings must be evaluated against the specific commit, deployment version, and reproducible evidence available.

---

## 🔗 Project Links

| Resource | Link |
| :--- | :--- |
| **Truvell Website** | [https://truvell.live/](https://truvell.live/) |
| **LTA API (Render)** | [https://lucid-truth-audit.onrender.com/](https://lucid-truth-audit.onrender.com/) |
| **API Documentation** | [https://lucid-truth-audit.onrender.com/docs](https://lucid-truth-audit.onrender.com/docs) |
| **Health Endpoint** | [https://lucid-truth-audit.onrender.com/healthz](https://lucid-truth-audit.onrender.com/healthz) |
| **Readiness Endpoint** | [https://lucid-truth-audit.onrender.com/readyz](https://lucid-truth-audit.onrender.com/readyz) |
| **GitHub Repository** | [stickneycorey1-source/Lucid-Truth-Audit-](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/) |
| **Agent Ready Scan (Web)** | [98/100 — Excellent](https://agent-ready.dev/scan/MgmCQxNLDF) |
| **Agent Ready Scan (API)** | [77/100 — Render Service](https://agent-ready.dev/scan/aAoGH4fMw5) |

---

## 🏗 Architecture & Request Flow

Lucid-Truth-Audit is designed to sit as an evidence-oriented security and governance layer for AI application workflows, separating **active enforcement** from **shadow observation**.

```mermaid
flowchart LR
    Client([AI App / Client])

    subgraph Gateway["Lucid-Truth-Audit (LTA) Gateway"]
        direction TB
        Guard["POST /api/v1/guard<br/>Active Inspection & Enforcement"]
        Shadow["POST /v1/shadow/ingest<br/>Shadow-Mode Observation"]
        
        subgraph Controls["Security & Governance Pipeline"]
            direction LR
            Input["Input Security &<br/>Normalization"]
            Inject["Prompt-Injection<br/>Defense"]
            PII["Sensitive-Data<br/>Redaction (PII/PHI)"]
            Policy["Policy<br/>Enforcement"]
            Input --> Inject --> PII --> Policy
        end

        Audit[("Cryptographic<br/>Audit Evidence")]
    end

    Client --> Guard
    Client -.->|"Non-blocking telemetry"| Shadow
    Guard --> Controls
    Controls --> Audit
    Shadow -.->|"Logged separately"| Audit
    Policy --> Decision([Allow / Redact / Block])
```

### What LTA Is Designed to Do

| Capability | Design Scope |
| :--- | :--- |
| **Input Security** | Normalization and inspection of potentially malicious or manipulated input. |
| **Prompt-Injection Defense** | Detection and handling of suspicious instructions and encoded content. |
| **Sensitive-Data Protection** | Detection and redaction controls for supported PII, PHI, and secret patterns. |
| **Policy Enforcement** | Configurable policy checks and governance-oriented controls. |
| **API Gateway** | Controlled interfaces for AI request inspection and policy enforcement. |
| **Audit Evidence** | Structured records and cryptographic integrity mechanisms. |
| **Shadow Evaluation** | Mechanisms for observing and evaluating requests without treating shadow processing as an enforcement decision. |

> [!IMPORTANT]
> Implementation status and effectiveness must be established through **source inspection, reproducible tests, and independent review**. A feature description is not proof that a control is effective.

---

## 📡 API Overview

The service exposes the following documented endpoints:

| Endpoint | Purpose |
| :--- | :--- |
| `/api/v1/guard` | AI request inspection and policy enforcement |
| `/v1/shadow/ingest` | Shadow-mode event ingestion |
| `/healthz` | Service health |
| `/readyz` | Service readiness |
| `/docs` | Interactive API documentation |

Authentication and request requirements depend on the configured deployment.

> [!CAUTION]
> **Data Handling Notice:** Do not submit real personal, confidential, regulated, or production data to an evaluation environment unless the applicable data-handling controls have been reviewed.

---

## 🔐 Evidence and Audit Integrity

LTA emphasizes evidence that can be inspected and independently reproduced across six core categories:

1. **Source-code evidence** — commit-pinned implementation inspection.
2. **Test results** — reproducible test suites and verification procedures.
3. **Audit-chain integrity** — cryptographic verification of recorded ledger entries.
4. **Configuration & deployment evidence** — environment and runtime state records.
5. **Independent security-review findings** — external and adversarial assessments.
6. **Known limitations** — unresolved issues, open risks, and remediation records.

> [!WARNING]
> - Cryptographic hashes can help establish whether recorded data has changed. They do **not** independently prove that the original data was accurate, complete, anonymous, or lawfully collected.
> - A passing test suite does **not** establish the absence of vulnerabilities.

---

## 🏷 Assurance and Evidence Labels

Truvell uses explicit evidence labels to prevent claims from exceeding what has actually been demonstrated:

| Label | Meaning |
| :--- | :--- |
| ![VERIFIED](https://img.shields.io/badge/VERIFIED-16a34a?style=flat-square) | Supporting evidence was directly inspected or reproduced. |
| ![REPORTED](https://img.shields.io/badge/REPORTED-2563eb?style=flat-square) | A person or system supplied the claim, but it has not been independently reproduced. |
| ![UNVERIFIED](https://img.shields.io/badge/UNVERIFIED-d97706?style=flat-square) | Supporting evidence is currently insufficient. |
| ![PLANNED](https://img.shields.io/badge/PLANNED-64748b?style=flat-square) | Proposed work that has not yet been demonstrated. |
| ![OUTSTANDING](https://img.shields.io/badge/OUTSTANDING-dc2626?style=flat-square) | A known issue or required validation remains incomplete. |

*A reported result must not be presented as independently verified. A planned capability must not be described as an implemented control.*

---

## 🧪 Multi-Model Evaluation Program

![Status](https://img.shields.io/badge/Status-Framework_Under_Preparation-64748b?style=flat-square)

Truvell is developing a structured evaluation program to compare LTA against independent AI models and evaluation methods.

- **Planned Participants:** OpenAI models, Anthropic Claude, Google Gemini, and independent adversarial evaluators.
- **Evaluation Scope:** Prompt-injection detection, false-positive/false-negative rates, sensitive-data detection, policy consistency, adversarial robustness, evidence integrity, reproducibility, and documentation accuracy.

### Evaluation Principles
- Use deterministic ground truth wherever possible.
- Separate measured results from model-generated opinions.
- Record exact model identifiers and evaluation dates.
- Preserve test-case identifiers and reproducible procedures.
- Distinguish verified findings from reported or unverified claims.
- Do **not** treat an LLM judge as independent ground truth.
- Keep security review and benchmark evaluation separate.

*No comparative performance result is claimed by this section.*

---

## ⚖️ AI Governance and Standards Mapping

| Framework | Intended Area of Alignment |
| :--- | :--- |
| **EU AI Act** | AI system risk management, transparency, and applicable obligations |
| **NIST AI RMF** | AI risk identification, measurement, management, and governance |
| **ISO/IEC 42001** | AI management-system principles |
| **OWASP Top 10 for LLM** | Common security risks in LLM applications |
| **GDPR** | Personal-data protection and applicable processing obligations |
| **HIPAA** | Applicable protections for covered health information |
| **PCI DSS** | Applicable payment-card data security requirements |

> [!NOTE]
> These are framework references and intended areas of alignment. They are **not** certifications, legal opinions, or proof of regulatory compliance. Applicability depends on the system, deployment, organization, data, jurisdiction, and actual implementation.

---

## 🤖 Agent Readiness

[![Agent Ready](https://agent-ready.dev/api/badge/truvell.live)](https://agent-ready.dev/scan/MgmCQxNLDF)

| Target | Score | Breakdown / Notes | Report |
| :--- | :--- | :--- | :--- |
| **Truvell Public Website** (`truvell.live`) | **98 / 100** *(Excellent)* | Page checks: `25/25` • `llms.txt`: `10/10` • Accessibility: `16/16` • Site checks: `14/15` *(missing public OpenAPI discovery spec)* | [View Scan](https://agent-ready.dev/scan/MgmCQxNLDF) |
| **LTA Render Service** | **77 / 100** | Separate API service scan | [View Scan](https://agent-ready.dev/scan/aAoGH4fMw5) |

*These scores measure agent discoverability and accessibility. They are not security certifications, penetration-test results, AI governance assessments, or evidence of EU AI Act compliance.*

---

## 📦 DEEPBOM Artifact Evidence

**DEEPBOM Artifact Evidence** is a potential supporting tool for static inspection of serialized AI model artifacts:

- **Supported Formats:** TensorFlow Lite (`.tflite`), ONNX (`.onnx`), GGUF, SafeTensors, Core ML, ExecuTorch.
- **Scope:** Static inspection of model-file structure, tensor encodings, quantization, and related properties.
- **Limitations:** Does not independently establish runtime behavior, model accuracy, safety, latency, or regulatory compliance.

*No claim is made here that DEEPBOM is integrated into the LTA runtime.*

---

## 🛡️ Security and Responsible Disclosure

Security findings should be reported with enough information to reproduce and assess the issue without exposing credentials, personal data, or production secrets.

- **Distinguish clearly between:** Confirmed vulnerabilities, reproducible security weaknesses, potential attack paths, documentation discrepancies, and unverified hypotheses.
- **Do not** publish sensitive exploit details or credentials in public issues.
- Always anchor findings to a clearly identified **commit hash** and **deployment version**.

---

## 🤝 Development and Contributions

Contributions should prioritize:
1. Security and privacy
2. Correctness and reproducibility
3. Clear evidence and provenance
4. Fail-safe behavior
5. Maintainable implementation
6. Accurate documentation

Changes should include appropriate tests and documentation. Security-sensitive changes should receive independent review before release.

---

## 🏛 Project Identity & License

- **Truvell** is the external product identity.
- **Lucid-Truth-Audit (LTA)** is the underlying engineering, security, and governance project.
- **License:** Refer to the repository's applicable license and ownership notices before copying, redistributing, or commercially using this project.
