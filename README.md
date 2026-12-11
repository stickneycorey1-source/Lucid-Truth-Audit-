# Truvell

**Deterministic AI Security & Zero-Retention Cryptographic Audit Gateway**

[![License: Proprietary](https://img.shields.io/badge/License-Proprietary%20(All%20Rights%20Reserved)-1e3a8a?style=flat-square)](./BRAND.md)
[![Production Gates: 5/5 Passing](https://img.shields.io/badge/Production%20Gates-5%2F5%20Passing-15803d?style=flat-square)](#validation--live-verification)
[![Automated Tests: 405 Passing](https://img.shields.io/badge/Automated%20Tests-405%20Passing-15803d?style=flat-square)](#validation--live-verification)
[![EU AI Act: Art. 12 & 50 Aligned](https://img.shields.io/badge/EU%20AI%20Act-Art.%2012%20%26%2050%20Aligned-0f766e?style=flat-square)](#security--compliance-architecture)
[![Frameworks: NIST AI RMF | OWASP LLM](https://img.shields.io/badge/Frameworks-NIST%20AI%20RMF%20%7C%20OWASP%20LLM-0369a1?style=flat-square)](#security--compliance-architecture)
[![Audit Ledger: Zero-Retention SHA-256](https://img.shields.io/badge/Audit%20Ledger-Zero--Retention%20SHA--256-4338ca?style=flat-square)](#security--compliance-architecture)

> **Evidence before assurance.** Truvell sits inline (`/v1/chat/completions`, `/api/v1/guard`) or out-of-band (`/v1/shadow/ingest`) to canonicalize obfuscated prompt injections, redact regulated PII/PHI/PCI, enforce vertical compliance policies, and commit tamper-evident SHA-256 audit proofs without persisting raw prompts.

* **Primary Domain:** `https://https://truvell.live/` | **API Gateway:** `https://api.https://truvell.live/`
* **Canonical Docs:** [`SECURITY.md`](./SECURITY.md) · [`PRICING.md`](./PRICING.md) · [`BRAND.md`](./BRAND.md)

## Core Capabilities
1. **Deterministic Obfuscation Canonicalizer:** Normalizes Unicode/NFKC, strips zero-width/BiDi controls, folds Cyrillic/Greek homoglyphs and leetspeak, and decodes nested Base64/Hex payloads in milliseconds.
2. **Vertical Policy Packs (YAML):** Pre-built enforcement for **FMCSA Logistics** (`logistics_fmcsa`), **HIPAA Safe Harbor** (`healthcare_hipaa`), **PCI-DSS v4.0** (`finance_pci`), and **General Enterprise** (`general_enterprise`).
3. **Zero-Latency Shadow Mode (`POST /v1/shadow/ingest`):** Asynchronous traffic mirroring (`HTTP 202`) adding **0 ms** to critical-path latency.
4. **Zero-Retention SHA-256 Ledger (`GET /v1/audit/verify`):** Raw prompts are inspected in volatile RAM only and discarded; append-only cryptographic digests verify ledger integrity on demand.

## Security & Compliance Architecture
See **[`SECURITY.md`](./SECURITY.md)** for full details.
* **Fail-Closed Peppered HMAC Auth:** Versioned HMAC-SHA256 credential verification across isolated `admin`, `client`, and `shadow` RBAC roles.
* **GDPR Art. 17 + EU AI Act Art. 12 Reconciliation:** Zero raw PII stored on disk—tamper-evident digests provide audit proof without erasable personal data conflicts.
* **Customer-Hosted VPC Ready:** Deploy inside AWS, Azure, or GCP via Docker, Helm, or Terraform with BYO-LLM keys.

## Validation & Live Verification
| Gate | Endpoint | Role | Status |
| :--- | :--- | :--- | :---: |
| **1. Root & Discovery** | `HEAD /` · `GET /` | Public (`X-Powered-By: Truvell`) | **PASS (`200`)** |
| **2. Readiness Probe** | `GET /readyz` · `HEAD /readyz` | Public ledger & pack check | **PASS (`200`)** |
| **3. Inline Guardrail** | `POST /api/v1/guard` | `client` (`X-API-Key`) | **PASS (`200`)** |
| **4. Async Shadow Ingest** | `POST /v1/shadow/ingest` | `shadow` (`X-API-Key`) | **PASS (`202`)** |
| **5. Audit Chain Integrity** | `GET /v1/audit/verify` | `admin` (`X-API-Key`) | **PASS (`200`)** |

* **Automated Regression Suite:** `405 passed, 0 failed` across canonicalization evasion, RBAC boundaries, and ledger tamper checks.

## Quickstart
```bash
curl -X POST "https://api.https://truvell.live//api/v1/guard" -H "X-API-Key: $TRUVELL_CLIENT_KEY" -H "Content-Type: application/json" -d '{"model_input":"Confirm BOL #4492 delivery window.","policy_pack":"logistics_fmcsa"}'
```

## Canonical Pricing
Full terms in **[`PRICING.md`](./PRICING.md)** (Annual upfront billing; zero unpredictable per-token PAYG):
* **Founding Design Partner *(3 Slots Only)*:** **$500 refundable deposit** (100% credited to Year 1) · 14-day shadow audit + **40% Year 1 discount**.
* **Standard Commercial Shadow Pilot:** **$2,000 flat upfront** (100% credited to Year 1) · 30-day shadow-to-inline pilot & executive risk readout.
* **Annual Tiers:** **Starter** `$18,000/yr` (100K reqs/mo) · **Mid-Market** `$36,000/yr` (500K reqs/mo) · **Enterprise VPC** `$78,000/yr` + `$3,500` onboarding (2M reqs/mo, Customer VPC, BYO-LLM).

## License
Copyright © 2026 **Truvell**. All rights reserved. Proprietary software—evaluation and licensed enterprise use only.
