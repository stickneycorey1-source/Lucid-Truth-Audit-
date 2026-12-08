# Validation and Benchmarks

**Evidence date:** 2026-12-08  
**Repository:** `stickneycorey1-source/Lucid-Truth-Audit-`  
**Latest main commit observed:** `5444842925b2133bea6d82c61f6329edd8b458ae`

## Executive summary

The latest recorded main commit has six successful GitHub Actions workflows and is reported by Render as deployed with status `live`. Limited live Turso preview checks verified both remote stores and their recorded chains. Production Turso activation is not verified.

**No performance benchmark baseline is currently published.** CodSpeed returned no enabled repositories for this account, and no CodSpeed runs are available for LTA. Functional CI results and a small staging request check must not be represented as latency, throughput, memory, or scalability benchmarks.

## CI evidence

All six workflows completed successfully for commit `5444842`:

| Workflow | Run | Result |
|---|---:|---|
| GitHub Pages | [#75](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48142251805) | Success |
| Security & Audit Test Suite | [#273](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48142251792) | Success |
| pytest | [#324](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48142251971) | Success |
| CI — Pytest & Branch Coverage | [#359](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48142251831) | Success |
| Lucid-Truth-Audit CI | [#993](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48142251861) | Success |
| CodeQL Advanced | [#259](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48142251994) | Success |

These results establish that the configured workflows passed for the identified commit. They do not establish that every test file, every live integration, every adversarial condition, or production configuration has been exercised.

## Live Turso preview evidence

The preview environment used separate primary-ledger and HMAC Turso databases.

| Check | Observed result | Scope limitation |
|---|---|---|
| Primary ledger connection | Connected | Preview only |
| Primary SHA-256 chain | Valid; 9 entries checked | Does not establish production storage |
| HMAC store connection | Connected | Preview only |
| HMAC chain | Valid; 2 entries checked | Does not establish production storage |
| HMAC checkpoint | Create and verify succeeded; verified through sequence 2 | Preview only |
| Negative authentication control | Unauthenticated audit verification returned HTTP 403 | One configured preview endpoint |
| Concurrent guard requests | Five benign mock-provider requests returned HTTP 200 | One application instance; not multi-instance database concurrency |
| Preview redeploy persistence | Primary ledger count remained present and increased from 4 to 9 across the observed preview redeploy | Formal post-restart append/read and both-chain verification remains an open release gate |

The detailed run notes and production boundary are in [TURSO_REMOTE_STORAGE_VALIDATION.md](TURSO_REMOTE_STORAGE_VALIDATION.md).

## Production deployment and health probe

Render's control plane reported the latest production deployment as `live` on commit `5444842`.

A fresh external fetch probe on 2026-12-08 returned HTTP 503 for:

- `https://lucid-truth-audit.onrender.com/`
- `https://lucid-truth-audit.onrender.com/healthz`
- `https://lucid-truth-audit.onrender.com/readyz`

A repeated probe returned the same HTTP 503 for `/healthz` and `/readyz`. The Render request-log query filtered for HTTP 503 and the application-error-log query returned no matching entries in the inspected time window. This does not identify the cause. It means production endpoint health is **unconfirmed by the available probe** and must be checked with a direct client before the site or README claims the service is healthy.

Render's deployment status is not a substitute for a successful HTTP health/readiness response. No production storage mode or secret was changed during these checks.

## Performance benchmark status

No CodSpeed repository or run is connected to LTA. No measured p50/p95/p99 latency, requests per second, error-rate curve, CPU profile, memory profile, or multi-instance scaling result is available for publication.

The following observed numbers are integration checks, not performance benchmarks:

- Five concurrent benign mock-provider guard requests returned HTTP 200 on one preview instance.
- A separate controlled rate-limit check allowed the first five sequential requests and rejected the sixth with HTTP 429 for the isolated test tenant, as documented in the README.

Do not infer throughput, sustainable concurrency, tail latency, capacity, or production performance from these checks.

## Reproducible benchmark plan

A future performance baseline should record:

1. Exact commit SHA, Python/runtime version, dependency lock state, hosting region, instance size/count, and storage backend.
2. Workload mix: valid requests, policy blocks, redaction cases, provider proxy, audit appends, and verification reads.
3. Warm-up duration, test duration, request concurrency, connection reuse, payload sizes, and rate-limit configuration.
4. p50/p95/p99 latency, throughput, HTTP status/error rate, CPU, peak memory, and database append/verification time.
5. Single-instance and multi-instance runs as separate experiments.
6. Baseline and candidate runs on comparable hardware, with raw artifacts and a clear comparison method.

Use an isolated staging environment. Never load-test production or disclose API keys in logs or benchmark artifacts without explicit authorization and a controlled secret-injection path.

## Open release gates

Track and close the live integration gates in [issue #50](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50):

- Two independent application instances writing concurrently to the same primary and HMAC Turso stores, followed by complete sequence and chain verification.
- Controlled database connectivity failure and recovery, with fail-closed behavior and no silent local fallback.
- Formal restart/redeploy append/read and verification of both chains.
- Direct production health/readiness confirmation and effective environment inspection, including linked environment groups.
- Explicit migration and rollback review before any production storage change.

The OpenAPI schema endpoint remains intentionally disabled, matching the existing security test. Agent-readability scoring is secondary to preserving this established security boundary; use the published Markdown API reference instead.

## Interpretation

A passing CI workflow proves only that the configured workflow completed successfully for its commit. A valid hash chain supports integrity verification under the verifier's threat model; it does not prove truth, completeness, source authority, legal currency, or compliance. A healthy process does not prove durable storage or backup recoverability. A performance claim requires a measured, reproducible workload and retained result artifacts.

## Agent readability validation — historical preview scan

A prior PR-preview scan at [scan sv1Nqj4kN6](https://agent-ready.dev/scan/sv1Nqj4kN6) scored 98/100 before the public OpenAPI route was removed to preserve the repository's existing docs-disabled security behavior:

- Overall score: **98/100 — excellent**, 99th percentile in the scan corpus.
- `llms.txt`: **100/100**.
- Accessibility: **100/100**.
- Site checks: 15/15 passed; protocol: 1/1 passed; accessibility checks: 16/16 passed; page checks: 24/25 passed.
- The sole failing page check was `x-robots-tag: noindex`, which is present on the Render pull-request preview. This is a preview-environment header; it is not evidence that the production site has the same directive. Re-scan the production hostname after merge before publishing a production score or badge.

The scan was run against the PR preview, not the production hostname. It is now a historical result, not the current branch score. The `/openapi.json` route was removed after CI surfaced an existing test that explicitly requires it to return 404. That security behavior is preserved; the public Markdown API reference remains available. A fresh scan of the updated preview is pending. Do not represent the historical preview score as a production score.