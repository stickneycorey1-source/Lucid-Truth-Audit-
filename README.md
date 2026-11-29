# Lucid-Truth-Audit

[![CI — Pytest & Branch Coverage](https://img.shields.io/badge/CI%20%E2%80%94%20Pytest%20%26%20Branch%20Coverage-passing-brightgreen)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
[![Live Render Smoke Test](https://img.shields.io/badge/Live%20Render%20Smoke%20Test-passing-brightgreen)](https://lucid-truth-audit.onrender.com)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688)](https://fastapi.tiangolo.com/)
[![Pydantic](https://img.shields.io/badge/Pydantic-v2-e92063)](https://docs.pydantic.dev/)
[![Coverage](https://img.shields.io/badge/coverage-branch--enabled-brightgreen)](#validation--coverage)
[![Render](https://img.shields.io/badge/Render-Live%20API-46E3B7)](https://lucid-truth-audit.onrender.com)
[![Privacy](https://img.shields.io/badge/Privacy-Zero--Retention-2ea44f)](#privacy--zero-retention)
[![Audit Ledger](https://img.shields.io/badge/Audit%20Ledger-SHA--256%20Hash--Chain-4c1)](#audit-ledger--integrity)
[![Security](https://img.shields.io/badge/Security-BiDi%20%26%20Homoglyph%20Hardened-d97706)](#security-hardening)
[![Live Smoke](https://img.shields.io/badge/Live%20Smoke-9%2F9%20Passed%20(100%25)-2ea44f)](#validation--coverage)
[![Unit & Hardening](https://img.shields.io/badge/Unit%20%26%20Hardening-303%2F303%20Passed-2ea44f)](#validation--coverage)

Enterprise AI governance and prompt guardrail microservice engineered by **Lucid Tech**. Built on **FastAPI** and **Pydantic v2** (`v2.4.0`), combining branch coverage enforcement, zero-retention payload handling, **SHA-256 hash-chained** audit logging, Unicode/BiDi/homoglyph hardening, and live verification on Render (`https://lucid-truth-audit.onrender.com`).

---

## Badge Reference

| Badge | Meaning & Target |
| :--- | :--- |
| **CI — Pytest & Branch Coverage** | GitHub Actions test and branch coverage suite (`passing`) |
| **Live Render Smoke Test** | Live smoke checks against `https://lucid-truth-audit.onrender.com` (`passing`) |
| **Python (`3.11 \| 3.12`)** | Supported Python runtime versions in CI and local test runs |
| **FastAPI (`0.115+`)** | ASGI web framework powering governance and audit endpoints |
| **Pydantic (`v2`)** | Strict schema validation and typed request/response contracts |
| **Coverage (`branch-enabled`)** | Branch coverage tracking enabled (`--cov-branch`) |
| **Render (`Live API`)** | Hosted microservice endpoint (`https://lucid-truth-audit.onrender.com`) |
| **Privacy (`Zero-Retention`)** | Zero-retention posture for governed payloads |
| **Audit Ledger (`SHA-256 Hash-Chain`)** | Tamper-evident audit entries linked via SHA-256 hash chain |
| **Security (`BiDi & Homoglyph Hardened`)** | Hardened against bidirectional override characters and homoglyph lookalikes |
| **Live Smoke (`9/9 Passed (100%)`)** | Live Render smoke suite result across health, guard, and audit checks |
| **Unit & Hardening (`303/303 Passed`)** | Unit and security hardening test suite result |

---

## Architecture & Endpoints

* **Service & Runtime**: FastAPI (`0.115+`) microservice (`lta` / `lta_app.py`) validated with Pydantic v2 across Python `3.11` and `3.12`.
* **Health & Readiness Probes**:
  * `GET /healthz` and `GET /readyz` for liveness and readiness checks.
* **Governance & Audit Endpoints**:
  * `POST /api/v1/guard` for prompt/payload guardrail evaluation.
  * `POST /v1/audit/verify` (and related audit routes) for cryptographic hash-chain verification.

---

## Validation & Coverage

### Suite Summary

| Suite / Gate | Scope | Status | Verification Details |
| :--- | :--- | :--- | :--- |
| **Unit & Hardening** | Core governance modules, schemas, sanitization, redaction, ledger | **303/303 Passed** | Branch coverage enabled (`--cov-branch`) |
| **Live Render Smoke** | Production service at `https://lucid-truth-audit.onrender.com` | **9/9 Passed (100%)** | Authenticated via `LTA_API_KEY` across health, guard, and audit endpoints |
| **CI Workflows** | `Lucid-Truth-Audit CI`, `pytest`, `CI — Pytest & Branch Coverage` | **Passing** | Python `3.11` & `3.12` matrix, JUnit/HTML reporting, and validation artifacts |
| **Dependency & Container** | Supply-chain & container image build | **Passing** | `pip_audit` dependency scan and `docker build` check |

### Local & CI Execution

```bash
# 1. Unit & hardening suite with branch coverage, JUnit XML, and self-contained HTML report
pytest --cov=lta --cov-branch --junitxml=report.xml --html=report.html --self-contained-html

# 2. Live / gap test suite against deployment
pytest tests/test_lta_gaps.py -rA

# 3. Dependency audit & container build check
pip_audit
docker build -t lucid-truth-audit:ci .

Artifact & Repo Hygiene
.gitignore excludes generated reports and caches (report.xml, report.html, .pytest_cache/) so commits remain clean.
CI archives validation bundles (such as lucid-truth-audit-3.11-validation) with SHA-256 digests for reproducible provenance checks.
Security, Privacy & Ledger Guarantees
Privacy & Zero-Retention
Enforces a Zero-Retention posture for governed payloads so sensitive prompts are not retained unnecessarily.
Runs payload normalization and PII redaction prior to downstream evaluation and verification.
Audit Ledger & Integrity
Chains audit entries with SHA-256 digests so tampering, truncation, or reordering can be detected deterministically.
Supports automated and API-driven chain verification.
Security Hardening
BiDi Control Defense: Strips or neutralizes bidirectional text-direction override/embedding characters that could mask instructions or identifiers.
Homoglyph & Unicode Hardening: Normalizes lookalike characters (NFKC) and malformed Unicode inputs prior to policy enforcement.
Authenticated Live Checks: Live tests authenticate with LTA_API_KEY and verify strict authorization boundaries.
Deployment & Configuration
Live API: https://lucid-truth-audit.onrender.com
Source Repository: https://github.com/stickneycorey1-source/Lucid-Truth-Audit-
Environment / Secrets: Set LTA_API_KEY in Render and GitHub Actions secrets for live smoke/gap test runs.


### Copy-Paste Command to Write & Push Inside Your Repo Clone

```bash
cat <<'EOF' > README.md
# Lucid-Truth-Audit

[![CI — Pytest & Branch Coverage](https://img.shields.io/badge/CI%20%E2%80%94%20Pytest%20%26%20Branch%20Coverage-passing-brightgreen)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
[![Live Render Smoke Test](https://img.shields.io/badge/Live%20Render%20Smoke%20Test-passing-brightgreen)](https://lucid-truth-audit.onrender.com)
[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-blue)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688)](https://fastapi.tiangolo.com/)
[![Pydantic](https://img.shields.io/badge/Pydantic-v2-e92063)](https://docs.pydantic.dev/)
[![Coverage](https://img.shields.io/badge/coverage-branch--enabled-brightgreen)](#validation--coverage)
[![Render](https://img.shields.io/badge/Render-Live%20API-46E3B7)](https://lucid-truth-audit.onrender.com)
[![Privacy](https://img.shields.io/badge/Privacy-Zero--Retention-2ea44f)](#privacy--zero-retention)
[![Audit Ledger](https://img.shields.io/badge/Audit%20Ledger-SHA--256%20Hash--Chain-4c1)](#audit-ledger--integrity)
[![Security](https://img.shields.io/badge/Security-BiDi%20%26%20Homoglyph%20Hardened-d97706)](#security-hardening)
[![Live Smoke](https://img.shields.io/badge/Live%20Smoke-9%2F9%20Passed%20(100%25)-2ea44f)](#validation--coverage)
[![Unit & Hardening](https://img.shields.io/badge/Unit%20%26%20Hardening-303%2F303%20Passed-2ea44f)](#validation--coverage)

Enterprise AI governance and prompt guardrail microservice engineered by **Lucid Tech**. Built on **FastAPI** and **Pydantic v2** (`v2.4.0`), combining branch coverage enforcement, zero-retention payload handling, **SHA-256 hash-chained** audit logging, Unicode/BiDi/homoglyph hardening, and live verification on Render (`https://lucid-truth-audit.onrender.com`).

---

## Badge Reference

| Badge | Meaning & Target |
| :--- | :--- |
| **CI — Pytest & Branch Coverage** | GitHub Actions test and branch coverage suite (`passing`) |
| **Live Render Smoke Test** | Live smoke checks against `https://lucid-truth-audit.onrender.com` (`passing`) |
| **Python (`3.11 \| 3.12`)** | Supported Python runtime versions in CI and local test runs |
| **FastAPI (`0.115+`)** | ASGI web framework powering governance and audit endpoints |
| **Pydantic (`v2`)** | Strict schema validation and typed request/response contracts |
| **Coverage (`branch-enabled`)** | Branch coverage tracking enabled (`--cov-branch`) |
| **Render (`Live API`)** | Hosted microservice endpoint (`https://lucid-truth-audit.onrender.com`) |
| **Privacy (`Zero-Retention`)** | Zero-retention posture for governed payloads |
| **Audit Ledger (`SHA-256 Hash-Chain`)** | Tamper-evident audit entries linked via SHA-256 hash chain |
| **Security (`BiDi & Homoglyph Hardened`)** | Hardened against bidirectional override characters and homoglyph lookalikes |
| **Live Smoke (`9/9 Passed (100%)`)** | Live Render smoke suite result across health, guard, and audit checks |
| **Unit & Hardening (`303/303 Passed`)** | Unit and security hardening test suite result |

---

## Architecture & Endpoints

* **Service & Runtime**: FastAPI (`0.115+`) microservice (`lta` / `lta_app.py`) validated with Pydantic v2 across Python `3.11` and `3.12`.
* **Health & Readiness Probes**:
  * `GET /healthz` and `GET /readyz` for liveness and readiness checks.
* **Governance & Audit Endpoints**:
  * `POST /api/v1/guard` for prompt/payload guardrail evaluation.
  * `POST /v1/audit/verify` (and related audit routes) for cryptographic hash-chain verification.

---

## Validation & Coverage

### Suite Summary

| Suite / Gate | Scope | Status | Verification Details |
| :--- | :--- | :--- | :--- |
| **Unit & Hardening** | Core governance modules, schemas, sanitization, redaction, ledger | **303/303 Passed** | Branch coverage enabled (`--cov-branch`) |
| **Live Render Smoke** | Production service at `https://lucid-truth-audit.onrender.com` | **9/9 Passed (100%)** | Authenticated via `LTA_API_KEY` across health, guard, and audit endpoints |
| **CI Workflows** | `Lucid-Truth-Audit CI`, `pytest`, `CI — Pytest & Branch Coverage` | **Passing** | Python `3.11` & `3.12` matrix, JUnit/HTML reporting, and validation artifacts |
| **Dependency & Container** | Supply-chain & container image build | **Passing** | `pip_audit` dependency scan and `docker build` check |

### Local & CI Execution

```bash
pytest --cov=lta --cov-branch --junitxml=report.xml --html=report.html --self-contained-html
pytest tests/test_lta_gaps.py -rA
pip_audit
docker build -t lucid-truth-audit:ci .

Artifact & Repo Hygiene
.gitignore excludes generated reports and caches (report.xml, report.html, .pytest_cache/) so commits remain clean.
CI archives validation bundles (such as lucid-truth-audit-3.11-validation) with SHA-256 digests for reproducible provenance checks.
Security, Privacy & Ledger Guarantees
Privacy & Zero-Retention
Enforces a Zero-Retention posture for governed payloads so sensitive prompts are not retained unnecessarily.
Runs payload normalization and PII redaction prior to downstream evaluation and verification.
Audit Ledger & Integrity
Chains audit entries with SHA-256 digests so tampering, truncation, or reordering can be detected deterministically.
Supports automated and API-driven chain verification.
Security Hardening
BiDi Control Defense: Strips or neutralizes bidirectional text-direction override/embedding characters that could mask instructions or identifiers.
Homoglyph & Unicode Hardening: Normalizes lookalike characters (NFKC) and malformed Unicode inputs prior to policy enforcement.
Authenticated Live Checks: Live tests authenticate with LTA_API_KEY and verify strict authorization boundaries.
Deployment & Configuration
Live API: https://lucid-truth-audit.onrender.com
Source Repository: https://github.com/stickneycorey1-source/Lucid-Truth-Audit-
Environment / Secrets: Set LTA_API_KEY in Render and GitHub Actions secrets for live smoke/gap test runs.
EOF
git status -sb && git add README.md && git commit -m "docs: restore full badge reference and validation documentation" && git push origin main


<FollowUp label="Want a single-line command to check the new HEAD commit on main after pushing?" query="Give a single-line python3 command using urllib.request to print the latest commit SHA, message, and check-run conclusions on main for stickneycorey1-source/Lucid-Truth-Audit-."/>