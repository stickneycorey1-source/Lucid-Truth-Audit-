# Security Policy & Architecture Posture

## Supported Versions

| Version | Status | Support & Security Updates |
| :--- | :--- | :--- |
| `2.4.x` | **Active** | Full security patches, evasion normalizer updates, and zero-warning CI verification |
| `< 2.4.0` | Unsupported | Upgrade to `2.4.0` or later |

---

## Security & Zero-Retention Guarantees

* **Zero Raw-Prompt Persistence:** `lta/audit_ledger.py` computes a SHA-256 digest (`payload_sha256`) of incoming content in memory and persists only cryptographic hashes, timestamps, tenant IDs, policy versions, provenance hashes, redaction category labels (e.g., `["MRN", "SSN", "CDL"]`), and latency telemetry. Raw prompts and raw PII/PHI never touch disk.
* **Dual Tamper-Evident Audit Chains:**
  * `AuditLedger` links every record to `prev_hash` (starting from `GENESIS_HASH = "0" * 64`) in SQLite WAL mode (or PostgreSQL), verifiable at `GET /v1/audit/verify`.
  * `HmacAuditLog` (enabled via `AUDIT_HMAC_KEY >= 32` bytes) provides per-tenant HMAC-SHA256 event logs and signed checkpoints at `POST /v1/audit/checkpoint` and `POST /v1/audit/checkpoint/verify`.
* **Evasion & Input Hardening:**
  * Normalizes NFKC/fullwidth text, strips zero-width and BiDi override characters (`U+200B–U+200F`, `U+202A–U+202E`), folds Cyrillic/Greek homoglyphs and ASCII leetspeak (`013457@$`), and decodes nested Base64 and Hex payloads.
  * Custom `RequestValidationError` handler sanitizes non-finite floats (`NaN`, `Inf`), raw `bytes`, and exceptions into deterministic `HTTP 422` responses (preventing `500` JSON serialization crashes).
* **Fail-Closed Authentication, RBAC & Proxy Hardening:**
  * Unconfigured keyrings fail closed (`500 auth.unconfigured`); missing or invalid keys are rejected (`403` / `401`) and throttled per IP via `auth_fail_limiter` (`429`).
  * Set `TRUSTED_PROXY_HOPS=1` behind Render or any reverse proxy so IP rate limiting reads the trusted proxy hop rather than a spoofable `X-Forwarded-For` header.
  * Non-admin tenants cannot override `X-LTA-Policy` / `X-LTA-Provider` (`403`) or access `/v1/audit/verify`, `/v1/audit/export`, or `/metrics`.
* **Transport & Payload Limits:**
  * Pure-ASGI `StreamingBodyLimitMiddleware` enforces `LTA_MAX_BODY_BYTES` (`256 KiB` default, `413` on overflow) on both `Content-Length` and chunked transfers without buffering oversized bodies in memory.
  * Non-local upstream provider URLs must use `https://` (`validate_upstream_url`), private IPs are blocked, and upstream error messages scrub bearer tokens and API keys (`sk-...`, `ghp_...`, `AIza...`) before logging.
  * Responses include `Cache-Control: no-store`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `X-Request-ID`.

---

## Reporting a Vulnerability

Please **do not** open public GitHub issues for suspected security vulnerabilities, policy bypasses, or credential exposures.

* **Contact:** Corey Allen Stickney / Lucid Tech via GitHub Security Advisories (`https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/advisories/new`).
* **Include:** Affected endpoint or policy pack, reproduction steps or sanitized payload, expected vs. actual behavior, and impact assessment.
* **Response Target:** Initial acknowledgment within **48 hours** and remediation plan within **5 business days**.
