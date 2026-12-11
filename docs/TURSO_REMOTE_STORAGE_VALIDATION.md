# Turso Remote Audit Storage — Validation Record

**Record date:** 2026-12-08  
**Merged change:** [PR #47](https://github.com/stickneycorey1-source/Truvell/pull/47)  
**Merge commit:** `6541b67d2ef13522ab750a4aa8d2586a0f116734`  
**Preview candidate:** `5a17b4bacb53847ae3008ad6bb758faedf42d921`

## Executive status

The remote Turso integration is merged and passed all six post-merge GitHub Actions workflows. Authenticated live staging checks against the preview service verified both remote stores, audit-chain integrity, checkpoint behavior, and persistence across a preview redeployment.

**This is not a production Turso activation approval.** Production Render was still serving the prior deployment when checked. The service-level environment-variable listing did not show the Turso URL/token variables; linked environment-group variables are not included in that listing. The production storage backend therefore remains unconfirmed. Keep SQLite as the assumed production backend until deployment and runtime diagnostics prove otherwise.

## Evidence and results

### Merge and CI

- PR #47 merged into `main`.
- Merge commit: `6541b67d2ef13522ab750a4aa8d2586a0f116734`.
- All six GitHub Actions runs for the merge commit completed successfully:
  - pytest #321 — [run](https://github.com/stickneycorey1-source/Truvell/actions/runs/48141176268)
  - CodeQL Advanced #256 — [run](https://github.com/stickneycorey1-source/Truvell/actions/runs/48141176256)
  - Security & Audit Test Suite #270 — [run](https://github.com/stickneycorey1-source/Truvell/actions/runs/48141176245)
  - CI — Pytest & Branch Coverage #356 — [run](https://github.com/stickneycorey1-source/Truvell/actions/runs/48141176163)
  - Truvell CI #990 — [run](https://github.com/stickneycorey1-source/Truvell/actions/runs/48141176116)
  - GitHub Pages deployment #72 — [run](https://github.com/stickneycorey1-source/Truvell/actions/runs/48141176444)

### Authenticated preview validation

Preview service: `https://lucid-truth-audit-pr-47.onrender.com`

A preview-only API key was rotated and the preview redeployed successfully. No production credential was changed or disclosed.

The final authenticated diagnostics returned:

| Store | Backend | Connected | Chain valid | Entries checked |
|---|---|---:|---:|---:|
| Primary SHA-256 ledger | Turso | Yes | Yes | 9 |
| HMAC audit store | Turso | Yes | Yes | 2 |

Additional checks:

- `/v1/audit/verify` returned `chain_valid: true`, `total_entries: 9`, and no broken sequence.
- HMAC checkpoint creation and verification succeeded; the checkpoint verifier returned `ok: true` and `verified_through: 2`.
- Five concurrent benign mock-provider guard requests returned HTTP 200. They ran against one preview application instance; this is **not** a multi-instance concurrency test.
- Ledger entries persisted across the preview redeployment. The final ledger count increased from 4 to 9; HMAC count remained 2.
- An unauthenticated audit verification request returned HTTP 403 during the negative-control check, confirming the configured authentication gate.

### Production snapshot at time of review

Production URL: `https://lucid-truth-audit.onrender.com`

- `/healthz`: HTTP fetch succeeded; response reported `status: ok`, version `2.4.0`, and four loaded policy packs.
- `/readyz`: HTTP fetch succeeded; response reported `ready: true`, database, ledger, and rate limiter healthy, and `rate_limiter_shared: true`.
- Render service is configured for branch `main` with automatic deploys enabled.
- The latest Render deployment visible at review time was still commit `078a5866c2fb09c8a11ce38a4ebe3efce662e250` (PR #46), not the PR #47 merge commit.
- The service-level environment-variable name list contained `AUDIT_HMAC_KEY`, `LTA_API_KEY_PEPPER`, `LTA_REDIS_URL`, and `LTA_TEST_API_KEY`; no Turso variable names appeared in that list. Render notes that variables inherited from linked environment groups are not included, so this is not a complete environment inventory.
- Production Turso activation, production deployment of the merge commit, and production authenticated audit verification are **not verified**.

## Remaining release gates

The following live tests remain open and must not be represented as passed:

1. **Two-instance Turso concurrency:** run two independent application instances against the same primary and HMAC Turso databases, issue overlapping writes, then verify contiguous sequence allocation and both complete chains.
2. **Controlled failure and recovery:** in an isolated staging environment, induce a bounded database connectivity failure, verify fail-closed behavior and recovery after connectivity returns, and confirm no chain corruption or silent local fallback.
3. **Restart/redeploy persistence:** repeat authenticated append/read and both chain verifications after a controlled preview restart/redeploy.
4. **Production release verification:** confirm the production deployment is running the intended merge/release commit, inspect effective environment configuration without exposing values, and perform approved read-only health/readiness plus authenticated diagnostics before considering a storage migration.

Automated tests for SQLite multi-instance writes and simulated expired-stream/reconnection failures passed in CI. They are useful regression coverage but do not replace the live Turso tests above.

## Operational decision

- Keep local SQLite as the production assumption until the actual deployed commit and effective storage configuration are verified.
- Do not switch production to Turso as part of this validation record.
- Keep primary-ledger and HMAC database credentials separate and store them only in the hosting provider's secret store.
- Treat the beta remote DB driver as an integration risk requiring continued dependency and operational review.
- A valid cryptographic chain establishes consistency under the verifier's threat model; it does not establish truth, completeness, source authority, or legal compliance.

## Related documentation

- [Remote Turso storage setup and activation gate](TURSO_REMOTE_STORAGE.md)
- [System architecture](ARCHITECTURE.md)
- [API reference](API_REFERENCE.md)
- [PR #47 implementation and review history](https://github.com/stickneycorey1-source/Truvell/pull/47)

## Follow-up production deployment and endpoint probe — 2026-12-08

The documentation and evidence refresh is deployed to production:

- Render deployment `dep-dcc82640916s73cfrd4g` reports `live` on main commit `bbaa476a0eb9b4a037a89d78e49b321e99535b70`.
- All six GitHub Actions workflows completed successfully for this exact commit; run links are listed in [Validation and Benchmarks](VALIDATION_AND_BENCHMARKS.md).
- The production homepage and glossary fetched successfully.
- `/healthz` returned `status: ok`, version `2.4.0`, with four policy packs loaded.
- `/readyz` returned `ready: true`; database, ledger, HMAC audit, and shared rate-limiter checks all returned true.
- `/openapi.json` returned HTTP 404 as expected because the public OpenAPI schema is intentionally disabled.

**Current interpretation:** production deployment, liveness, and readiness were confirmed by direct checks after the documentation update. These point-in-time checks do not establish multi-instance storage safety, backup recovery, or production Turso activation.

No production storage mode, environment variable, or credential was changed. Production Turso activation remains unverified; keep SQLite as the production assumption until effective environment configuration and authenticated diagnostics establish otherwise.



## Production Turso Activation Verified (2026-12-11)
- **Canonical Domain:** `https://https://truvell.live/` · **API:** `https://api.https://truvell.live/`
- **Topology:** Separated Primary SHA-256 ledger (`LTA_AUDIT_DB_URL`) and HMAC audit store (`LTA_HMAC_AUDIT_DB_URL`) on remote Turso (`aws-us-east-2`), plus shared Redis rate limiting (`rate_limiter_shared: true`).
- **Restart Persistence Proof:** Shadow ingest `HTTP 202` (`audit_persisted: true`) -> full Render restart -> `/v1/audit/verify` returned `chain_valid: true`, `total_entries: 147` pre- and post-restart.
- **Verification Suite:** `12/12 PASS` (including 15-worker concurrency `200`s and RBAC/attack blocks) · Proof SHA-256: `73a10f9e3c2297755f019cb9a004b0ae969ca78c73ee1d003c7c88712de8dddc`.
