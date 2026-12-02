# Lucid-Truth-Audit (LTA)

[![Python](https://img.shields.io/badge/Python-3.11%20%7C%203.12-3776AB?style=flat-square&logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-Enterprise%20Gateway-009688?style=flat-square&logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Pydantic](https://img.shields.io/badge/Pydantic-v2%20Strict%20Schemas-E92063?style=flat-square&logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![Live Smoke Test](https://img.shields.io/badge/Live%20Smoke%20Test-9%2F9%20(100.0%25)-2EA44F?style=flat-square&logo=render&logoColor=white)](https://lucid-truth-audit.onrender.com)
[![Local Test Suite](https://img.shields.io/badge/Local%20Suite-297%20Passed-2EA44F?style=flat-square&logo=pytest&logoColor=white)](#verification--test-suite-reports)
[![CI Validation](https://img.shields.io/badge/CI%20Validation%20(Py%203.11)-171%20Passed-2EA44F?style=flat-square&logo=githubactions&logoColor=white)](#ci-validation--coverage-reports)
[![Core Statement Coverage](https://img.shields.io/badge/Core%20Statement%20Cov.-94.0%25%20(957%2F1018)-brightgreen?style=flat-square)](#ci-validation--coverage-reports)
[![Audit Ledger](https://img.shields.io/badge/Audit%20Ledger-SHA--256%20Hash--Chained-6E40C9?style=flat-square)](#cryptographic-audit-ledger--evidence-chain)

**Enterprise AI Governance, Deterministic Guardrail Gateway, Zero-Retention Shadow Ingestion, Rules-Driven Policy Evaluation, and Tamper-Evident Cryptographic Audit Ledger.**

Lucid-Truth-Audit (`LTA`) sits between enterprise clients and upstream LLM providers—enforcing NFKC normalization, PII/secret sanitization, rule-driven policy packs, per-tenant token-bucket rate limiting, zero-retention shadow ingestion, immutable provenance snapshots, and an append-only SHA-256 hash-chained SQLite audit ledger.

* **GitHub Repository:** [`stickneycorey1-source/Lucid-Truth-Audit`](https://github.com/stickneycorey1-source/Lucid-Truth-Audit)
* **Live Production Gateway:** [`https://lucid-truth-audit.onrender.com`](https://lucid-truth-audit.onrender.com)

---

## Security & Evidence Foundation

* **Zero Raw Prompt Retention:** Shadow audit records (`ZeroRetentionAuditRecord` in `app/api/shadow.py`) store digests, lengths, normalization/sanitization flags, and metadata rather than raw or sanitized prompt text, clearing prompt strings immediately after sanitization.
* **Fail-Closed Shadow & Evidence Handling:** Shadow ingestion (`app/api/shadow.py`) executes evaluation and audit recording before issuing a receipt and raises `HTTPException(503)` on failures; `POST /api/v1/evidence` (`app/main.py`) rejects invalid/non-canonical payloads with `HTTP 422` and duplicates with `HTTP 409`.
* **Unified Constant-Time Authentication:** `app/security.py` verifies `X-API-Key` and `Authorization: Bearer` tokens using `hmac.compare_digest`, enforces trial expiration (`403`) and sliding-window rate limits (`429`), and supports both `LUCID_TENANT_KEYS` and `LUCID_AUDIT_API_KEY`.
* **Row-Preserving Ledger Migrations & Rollbacks:** `app/ledger.py` guards `ROLLBACK` statements with `conn.in_transaction` and migrates legacy `audit_events` tables missing `id` forward into the hash-chained schema while preserving the original table under `audit_events_app_legacy_<ms>`.
* **Provenance Snapshots & Rules-Driven Policy Packs:** `lta/provenance.py` provides immutable `ProvenanceSnapshot` / `build_provenance_snapshot` digests, and `lta/policy_engine.py` compiles pack-defined `rules` alongside built-in injection and PII/secret controls.

---

## Verification & Test Suite Reports

### 1. Multi-Environment Test Execution

| Environment | Suite Scope | Runtime | Result | Wall Time |
| :--- | :--- | :--- | :--- | :---: |
| **Local Full Suite** | All unit, hardening, integration, provenance & policy tests | Python `3.12.16` / pytest `9.2.0` | **297 passed** (`0` failed) | `18.01s` |
| **GitHub Actions CI** | Core gateway & hardening validation (`audit_ledger.json`, Run `15309996477`) | Python `3.11` | **171 passed** (`exitcode: 0`) | `5.13s` |
| **Live Production Smoke Test** | `https://lucid-truth-audit.onrender.com` (`2026-11-29 13:28:24 UTC`) | 9 live HTTP checks | **9/9 passed (100.0%)** | `44.0 ms–92.5 ms` (`73.78 ms` mean) |

### 2. Core Module Coverage (`coverage/status.json` — Python 3.11 CI Run `15309996477`)

| Module | Statements | Missing | Statement Cov. | Branches | Partial | Missing Br. |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| `app/core/sanitizer.py` | 103 | 0 | **100.0%** | 46 | 1 | 1 |
| `app/security.py` | 131 | 1 | **99.2%** | 50 | 2 | 2 |
| `app/schemas/logistics_guard.py` | 110 | 2 | **98.2%** | 28 | 2 | 2 |
| `app/normalizer.py` | 81 | 3 | **96.3%** | 34 | 6 | 6 |
| `app/main.py` | 297 | 24 | **91.9%** | 72 | 9 | 11 |
| `app/api/shadow.py` | 116 | 10 | **91.4%** | 28 | 5 | 5 |
| `app/evidence_chain.py` | 85 | 9 | **89.4%** | 18 | 4 | 8 |
| `app/ledger.py` | 95 | 12 | **87.4%** | 12 | 5 | 5 |
| **Total Core App (`8` modules)** | **1,018** | **61** | **94.0%** | **288** | **34** | **40** |

---

## Cryptographic Audit Ledger & Evidence Chain

Every ledger entry in `audit_events` chains `prev_hash` into `entry_hash` via deterministic SHA-256 over canonicalized event fields, and `verify_chain()` validates sequence linkage and recomputed hashes across all records.

---

## Quickstart & Verification Commands

```bash
cd /root/Lucid-Truth-Audit- && pytest -q && rm -f lucid_audit_ledger.db* report.xml report.html && git status -sb
