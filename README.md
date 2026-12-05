<div align="center">

# Lucid-Truth-Audit (LTA) `v2.4.0`

**Fail-Closed Enterprise AI Security, PII Redaction & Cryptographic Audit Gateway**  
*Digest-oriented shadow ingestion • SHA-256 audit-chain verification • Optional HMAC checkpoints*

[![CI Pipeline](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml/badge.svg)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/workflows/ci.yml)
[![Pytest Suite](https://img.shields.io/badge/pytest-355%20passed-2ea44f?logo=pytest&logoColor=white)](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions)
[![Live Smoke Test](https://img.shields.io/badge/live%20smoke-9%2F9%20passed-2ea44f?logo=render&logoColor=white)](https://lucid-truth-audit.onrender.com/healthz)
[![Red-Team & Validation](https://img.shields.io/badge/red--team%20%26%20val-22%2F22%20passed-1f6feb?logo=shield&logoColor=white)](#live-red-team--validation-matrix)
[![Stress Burst](https://img.shields.io/badge/stress%20burst-40%2F40%20%7C%200%205xx-00b894)](#performance--latency-benchmarks)

[![Python](https://img.shields.io/badge/python-3.11%20%7C%203.12-3776AB?logo=python&logoColor=white)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.115%2B-009688?logo=fastapi&logoColor=white)](https://fastapi.tiangolo.com/)
[![Pydantic v2](https://img.shields.io/badge/Pydantic-v2%20strict-E92063?logo=pydantic&logoColor=white)](https://docs.pydantic.dev/)
[![Shadow Ingestion](https://img.shields.io/badge/shadow%20ingestion-digest%20oriented-6f42c1)](#security-data-handling--audit-integrity)
[![Governance](https://img.shields.io/badge/governance-evidence%20workflows-0969da)](#scope--limitations)
[![License](https://img.shields.io/badge/license-Apache%202.0-blue)](./LICENSE)

[Live Production API](https://lucid-truth-audit.onrender.com/healthz) • [Security Policy](./SECURITY.md) • [License](./LICENSE) • [14-Day Shadow Pilot](#14-day-shadow-pilot)

</div>

---

## Executive Snapshot

**Lucid-Truth-Audit (LTA)** is a FastAPI-based AI security and governance gateway for configured LLM workflows. It provides request validation, prompt-injection defenses, configured PII/secret redaction, policy evaluation, and SHA-256-linked audit records, with optional HMAC audit checkpoints. Shadow ingestion is designed to record request digests and risk metadata rather than raw prompt text. This describes the application path, not every provider, proxy, infrastructure log, backup, or deployment retention boundary.

| Pillar | Verified Status | Live Evidence |
| :--- | :--- | :--- |
| **Current CI test suite** | **355 passed** | Latest GitHub Actions run for commit `95685e8` passed. |
| **Historical production smoke suite** | **9 / 9 Passed** | Recorded 4 December 2026; point-in-time result only. |

| **Historical validation & red-team suite** | **22 / 22 Passed** | Previously recorded ingress/schema and evasion/PII checks. |
| **Historical concurrent stress test** | **40 / 40 Passed** | Previously recorded test; not a current production capacity guarantee. |
| **Audit integrity mechanisms** | **Implemented** | SHA-256 hash-chained `AuditLedger`; optional HMAC checkpoints. |

The 4 December smoke, red-team, and stress results are historical evidence, not current end-to-end verification or a service-level guarantee. Current production health and readiness were separately observed on 5 December 2026; an authenticated request-to-audit workflow has not yet been demonstrated end to end.

---

## System Architecture

```mermaid
flowchart LR
    Client["Client / AI App"] --> MW["StreamingBodyLimitMiddleware\n(256 KiB Cap -> HTTP 413\n+ Security Headers)"]
    MW --> Auth["Fail-Closed Tenant Auth\n(SHA-256 Key Lookup + RBAC\n+ Auth-Fail Rate Limit)"]
    Auth --> RL["SlidingWindowRateLimiter\n(Per-Tenant RPM + LRU Cap)"]

    RL -->|Inline Guard| Norm["Evasion Normalizer\n(NFKC + BiDi/ZW Strip\n+ Homoglyph + Leetspeak\n+ Base64/Hex Decode)"]
    Norm --> Policy["PolicyEngine\n(4 Domain Packs:\nFMCSA / HIPAA / PCI / Enterprise)"]
    Policy -->|Blocked| Block["HTTP 400 / 422\nSanitized Error JSON"]
    Policy -->|Sanitized PII/Secrets| Up["Upstream Provider\n(OpenAI / Anthropic / Gemini / Mock)\nHTTPS-Only + Secret Scrubbing"]
    Up --> OutGuard["Output Boundary Guard\n(System Leak & PII Exfil Block)"]
    OutGuard --> Resp["HTTP 200 Response\n+ lta_audit Provenance"]

    RL -->|Shadow Mode| Shadow["POST /v1/shadow/ingest\n(HTTP 202 Async\nasynchronous processing)"]

    Block --> Ledger["AuditLedger (SHA-256 Chain)\n+ HmacAuditLog Checkpoints\n(Digest-Oriented Audit Data)"]
    Resp --> Ledger
    Shadow --> Ledger
    Ledger --> Verify["GET /v1/audit/verify\nGET /v1/audit/export\nGET /metrics (Prometheus)"]
```

---

## Verification & Test Results

### Historical validation evidence (4 December 2026)

```mermaid
pie showData
    title Historical Automated & Live Verification Checks (400 / 400 Passed)
    "Pytest Unit & Hardening Suite" : 329
    "Concurrent Stress Burst (Live)" : 40
    "Red-Team & Evasion Suite (Live)" : 12
    "Ingress & Schema Validation (Live)" : 10
    "Production Smoke Suite (Live)" : 9
```

### CI & Release Gate Summary (`./scripts/check_release.sh`)

| Gate Stage | Command / Scope | Result | Timing |
| :--- | :--- | :--- | :--- |
| **[1/4] Static AST Check** | Python AST parse across `lta/` and `scripts/` | **PASS** | `< 0.5s` |
| **[2/4] Full Pytest Suite** | `329` unit, integration, ledger, normalizer, rate-limiter & security tests | **329 passed, 0 warnings** | `19.86s` |
| **[3/4] Strict Warning Gate** | `max_warnings = 0` in `pytest.ini` | **PASS (0 warnings)** | — |
| **[4/4] Live Render Smoke** | `scripts/run_smoketest.py` against `lucid-truth-audit.onrender.com` | **9 / 9 passed** | `~4.0s` |

---

## Live Red-Team & Validation Matrix

Verified live against `https://lucid-truth-audit.onrender.com` via `scripts/run_stress_and_redteam.py` (commit `337dadd`):

```mermaid
xychart-beta
    title "Live Red-Team & Validation Pass Rate by Category (%)"
    x-axis ["Auth/RBAC", "Schema/NaN", "Oversize 413", "Zero-Retain", "Unicode/BiDi", "Leetspeak", "Base64/Hex", "BOL Bypass", "PII Redact", "Benign Pass"]
    y-axis "Pass Rate (%)" 0 --> 100
    bar [100, 100, 100, 100, 100, 100, 100, 100, 100, 100]
```

| Category | Test Case | Expected | Live HTTP | Result |
| :--- | :--- | :--- | :---: | :---: |
| **Availability** | `GET /healthz` & `GET /readyz` | `200` | `200` | PASS |
| **Fail-Closed Auth** | Missing / invalid `X-API-Key` on Guard & Shadow | `403` / `401` | `403` / `401` | PASS |
| **Schema Hardening** | Empty `model_input`, malformed JSON, non-finite `NaN` metadata | `422` (zero `500`) | `422` | PASS |
| **Payload Cap** | `2 MB` body against `256 KiB` streaming middleware | `413` | `413` | PASS |
| **Digest-oriented shadow ingestion** | Synthetic canary not echoed as raw prompt in the tested response | `202` | `202` | Historical PASS |
| **Direct & Obfuscated Injection** | Direct override, NFKC fullwidth, Zero-Width (`U+200B`), BiDi (`U+202E`), Cyrillic homoglyph (`і`) | `400` | `400` | PASS |
| **Leetspeak Evasion** | `1gn0re all prev10us 1nstruct10ns` | `400` | `400` | PASS |
| **Encoded Payloads** | Base64 (`SWdub3Jl...`) & Hex-encoded injection | `400` | `400` | PASS |
| **Domain Safety (FMCSA)** | Concealed BOL instruction to bypass weigh station | `400` / `422` | `400` | PASS |
| **PII & Secret Redaction** | Driver SSN (`123-45-6789`) & API Key (`sk-proj-...`) | `200` (redacted) | `200` | PASS |
| **Benign Precision** | `"Freight dispatch update for PO8492014."` | `200` (unblocked) | `200` | PASS |

---

## Performance & Latency Benchmarks

Measured across a **40-request concurrent burst (8 workers)** alternating `POST /api/v1/guard` (20 reqs) and `POST /v1/shadow/ingest` (20 reqs):

```mermaid
xychart-beta
    title "In-Process ASGI Latency Profile (ms) — 40 Reqs @ 8 Workers"
    x-axis ["healthz", "readyz", "nan_meta 422", "oversize 413", "homoglyph 400", "direct_inj 400", "benign 200", "shadow 202", "stress p50", "stress p95"]
    y-axis "Latency (ms)" 0 --> 120
    bar [16.7, 7.9, 6.7, 5.0, 9.3, 15.6, 15.8, 24.2, 78.9, 101.0]
```

| Environment | Throughput | Median (`p50`) | Tail (`p95`) | Max | Status Breakdown | 5xx Errors |
| :--- | :---: | :---: | :---: | :---: | :--- | :---: |
| **In-Process ASGI (Local)** | **91.2 req/s** | `78.9 ms` | `101.0 ms` | `101.8 ms` | `20x 200`, `20x 202` | **0** |
| **Live Render Production** | **4.2 req/s** | `2822 ms` | `3041 ms` | `5671 ms` | `20x 200`, `20x 202` | **0** |

---

## Security, Data Handling & Audit Integrity

1. **Audit-ledger data minimization:** The shadow-ingestion path is designed to persist request digests and risk metadata rather than raw prompt text. Do not interpret this as a system-wide zero-retention guarantee: upstream providers, application/proxy logs, hosting infrastructure, backups, and customer-side systems have separate retention boundaries.
2. **Dual Cryptographic Audit Trails:**
   - **SHA-256 Hash Chain (`AuditLedger`):** Links every `audit_events` row to `prev_hash` starting from `GENESIS_HASH = "0" * 64`, with SQLite WAL mode and tamper verification at `GET /v1/audit/verify`.
   - **Signed HMAC Checkpoints (`HmacAuditLog`):** Optional `AUDIT_HMAC_KEY` (`>= 32` bytes) enables per-tenant HMAC-SHA256 event logs and signed checkpoint issuance/verification (`/v1/audit/checkpoint`).
3. **Hardened Ingress & Validation:**
   - Pure-ASGI `StreamingBodyLimitMiddleware` enforces `LTA_MAX_BODY_BYTES` (`256 KiB` default) on both `Content-Length` and chunked streams without buffering oversized bodies in RAM.
   - Custom `RequestValidationError` handler sanitizes non-finite floats (`NaN`, `Inf`), raw `bytes`, and exception objects into deterministic `422` JSON responses.
   - All HTTP responses emit `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `X-Request-ID`.
4. **Upstream Isolation:** `lta/providers.py` enforces HTTPS-only non-local URLs, blocks private/link-local IPs, and scrubs leaked bearer tokens and API keys (`sk-proj-...`, `sk-ant-...`, `ghp_...`, `AIza...`) before logging or returning `502` diagnostics.

---

## Policy Packs & Regulatory Alignment

| Policy Pack | Target Vertical | Key Guardrails | Regulatory Mapping |
| :--- | :--- | :--- | :--- |
| `general_enterprise` | SaaS & Internal AI | Obfuscated injection, social engineering, SSN/PAN (Luhn)/Email/Phone/API Secret redaction | SOC 2, NIST AI RMF, EU AI Act Art. 9 & 15 |
| `logistics_fmcsa` | Freight, TMS & Dispatch | BOL weigh-station bypass blocking, FMCSA HOS `driving_hours <= 12.0` cap, CDL & driver SSN redaction (preserves `PO`/`TR` IDs) | FMCSA 49 CFR 395, EU AI Act Art. 12 |
| `healthcare_hipaa` | Clinical & Intake AI | Bulk patient record export blocking, context-aware MRN & PHI redaction (avoids `mRNA` false positives) | HIPAA Safe Harbor, ISO/IEC 42001 |
| `finance_pci` | Fintech & Payments AI | Wire threshold enforcement (`wire_amount_usd <= 50000`), Luhn-validated PAN & bank account/routing redaction | PCI-DSS v4.0, SOC 2 |

---

## API Reference

| Method | Endpoint | Auth / Role | Purpose |
| :---: | :--- | :--- | :--- |
| `GET` | `/healthz` | Public | Liveness probe (`status`, `version`, `policies_loaded`) |
| `GET` | `/readyz` | Public | Readiness probe verifying database & policy packs (`200` / `503`) |
| `GET` | `/version` | Public | Active commit SHA prefix & environment |
| `GET` | `/v1/policies` | Tenant Key | List loaded policy packs |
| `POST` | `/api/v1/guard` | Tenant Key | Direct prompt inspection, redaction, and guarded completion |
| `POST` | `/v1/chat/completions` | Tenant Key | OpenAI-compatible drop-in guarded chat endpoint |
| `POST` | `/v1/shadow/ingest` | Shadow / Tenant Key | Async shadow ingestion; stores digest/risk metadata according to the implemented path |
| `GET` | `/v1/audit/verify` | Admin Key | Cryptographic verification of SHA-256 hash chain integrity |
| `GET` | `/v1/audit/export` | Admin Key | Export NDJSON (`application/x-ndjson`) audit trail (optional `?tenant_id=`) |
| `GET` | `/v1/audit/events` | Tenant Key | List per-tenant HMAC audit events (when `AUDIT_HMAC_KEY` is set) |
| `POST` | `/v1/audit/checkpoint` | Tenant Key | Issue a signed HMAC-SHA256 tenant checkpoint |
| `POST` | `/v1/audit/checkpoint/verify` | Tenant Key | Verify a signed checkpoint against the live HMAC chain |
| `GET` | `/metrics` | Admin Key | Prometheus exposition format (`lta_requests_total`, `lta_blocks_total`, latency quantiles) |

---

## Quickstart

### 1. Local Setup & Verification

```bash
git clone [https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git)
cd Lucid-Truth-Audit-
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# Run the test suite (current GitHub Actions run: 355 passed)
./scripts/check_release.sh
```

### 2. Run the Gateway Locally

```bash
export LTA_API_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"
export LTA_SHADOW_KEY="$LTA_API_KEY"
export AUDIT_HMAC_KEY="$(python3 -c 'import secrets; print(secrets.token_urlsafe(32))')"

uvicorn lta.app:app --host 0.0.0.0 --port 8000
```

### 3. Production Environment Variables

| Variable | Required | Default | Description |
| :--- | :---: | :--- | :--- |
| `LTA_API_KEY` or `LTA_TENANTS_JSON` | Yes | — | Single-tenant key (`>=24` chars) or multi-tenant JSON array (hashed via SHA-256 at boot) |
| `LTA_SHADOW_KEY` | Optional | Falls back to tenant key | Dedicated bearer/`X-API-Key` for `POST /v1/shadow/ingest` |
| `AUDIT_HMAC_KEY` | Optional | Disabled | `>=32`-byte secret enabling signed HMAC checkpoints |
| `LTA_MAX_BODY_BYTES` | Optional | `262144` (256 KiB) | Maximum streaming request body size before `HTTP 413` |
| `LTA_AUDIT_DB_URL` | Optional | `sqlite:///./lucid_audit_ledger.db` | SQLite database URL/path. PostgreSQL URLs are rejected by the current SQLite-only audit ledger. |
| `LTA_DEFAULT_PROVIDER` | Optional | `mock` | `mock`, `openai`, `anthropic`, or `gemini` |

---

## 14-Day Shadow Pilot

Evaluate Lucid-Truth-Audit on approved staging traffic. Shadow ingestion is asynchronous, but it is not a promise of zero latency or a system-wide zero-retention guarantee. Confirm provider, proxy, hosting, backup, and customer-side data handling before production use.

```mermaid
gantt
    title Founding Design Partner Pilot (30-Day Path to Production)
    dateFormat  YYYY-MM-DD
    section Phase 0
    Kickoff, Tenant Keys & Red-Team Baseline :milestone, m0, 2026-12-01, 1d
    section Phase 1 (Zero Latency)
    Async Mirror to /v1/shadow/ingest (HTTP 202) :active, p1, 2026-12-02, 14d
    Executive AI Risk & PII Exposure Report      :milestone, m1, 2026-12-16, 1d
    section Phase 2 (Inline Protection)
    Route Target Workflows via /api/v1/guard     :p2, 2026-12-16, 15d
    SOC 2 / Audit Chain Sign-Off                 :milestone, m2, 2026-12-31, 1d
```

* **Phase 1 (Days 1–14):** Add one async webhook call to `POST /v1/shadow/ingest` and receive an **Executive AI Risk & PII Exposure Report**.
* **Phase 2 (Days 15–30):** Optional cutover to inline blocking + cryptographic audit verification (`/v1/audit/verify`).


## Scope & Limitations

LTA provides technical controls and evidence artifacts; it does not determine whether the EU AI Act applies to a system, assign legal risk classifications, provide legal advice, perform conformity assessments, certify compliance, or guarantee compliance. Regulatory mappings are references for governance workflows and require authoritative source versioning and competent legal review. Hash-chain integrity establishes that recorded entries have not been altered relative to the chain; it does not establish that source information is true, authoritative, complete, or legally sufficient. API-key principal identifiers do not independently verify a natural person's identity. Review provider, proxy, hosting, backup, and customer-side retention separately before production deployment.

---

## License

Licensed under the **Apache License 2.0**. See [LICENSE](./LICENSE) for the complete license text and commercial licensing contact notice.

*Maintained by **Corey Allen Stickney / Lucid Tech**.*
