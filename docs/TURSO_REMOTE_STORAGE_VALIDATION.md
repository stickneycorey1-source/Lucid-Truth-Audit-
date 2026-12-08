# Turso Remote Audit Storage — Validation Record

**Record date:** 2026-12-08  
**Merged change:** [PR #47](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/pull/47)  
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
  - pytest #321 — [run](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48141176268)
  - CodeQL Advanced #256 — [run](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48141176256)
  - Security & Audit Test Suite #270 — [run](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48141176245)
  - CI — Pytest & Branch Coverage #356 — [run](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48141176163)
  - Lucid-Truth-Audit CI #990 — [run](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48141176116)
  - GitHub Pages deployment #72 — [run](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48141176444)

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
- [PR #47 implementation and review history](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/pull/47)

## Follow-up production deployment and endpoint probe — 2026-12-08

A follow-up check after the documentation deployment updated the production release record:

- Render's deployment control plane reports the latest deployment as `live` on main commit `5444842925b2133bea6d82c61f6329edd8b458ae`.
- All six GitHub Actions workflows completed successfully for that commit; run links are listed in [Validation and Benchmarks](VALIDATION_AND_BENCHMARKS.md).
- A fresh external fetch returned HTTP 503 for the production homepage, `/healthz`, and `/readyz`. A repeated fetch returned HTTP 503 for `/healthz` and `/readyz` again.
- The Render request-log query filtered for HTTP 503 and the application-error-log query returned no matching entries in the inspected time window.

**Current interpretation:** the deployment control plane reports the release as live, but production endpoint health is unconfirmed by the available external probes. The absence of matching logs does not explain the 503 response. Recheck with a direct client and inspect the service's live request path before making a healthy/available claim. Do not infer that the production app is healthy solely from the Render deployment state.

No production storage mode, environment variable, or credential was changed during this follow-up. Production Turso activation remains unverified; keep SQLite as the production assumption until the effective environment configuration and authenticated diagnostics establish otherwise.

## Performance benchmark status

CodSpeed currently reports no enabled repositories for this project, and no CodSpeed run data is available. No measured performance baseline is published. The five-request preview concurrency check is a functional integration check against one application instance, not a throughput or scalability benchmark. See [Validation and Benchmarks](VALIDATION_AND_BENCHMARKS.md) for the measurement plan and evidence boundaries.