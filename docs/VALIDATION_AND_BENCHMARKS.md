# Validation and Benchmarks

## Current production verification — 2026-12-18

**Production runtime version at verification:** 2.4.1  
**Production commit:** 715f20e80f73b9f5253cc1c63c9aa3e1b927fdb9  
**Render deployment:** dep-dciebjvb9u1s73d5il70  
**Deployment status:** LIVE; build and deploy completed successfully.

Read-only verification on both https://api.truvell.live and the Render service observed:

- /healthz returned HTTP 200.
- /readyz returned ready=true.
- database_ok=true.
- ledger_ok=true.
- hmac_audit_ok=true.
- rate_limiter_ok=true.
- rate_limiter_shared=true.
- policies_loaded=4.
- /version returned commit 715f20e and environment production.

These are point-in-time endpoint observations. They do not establish continuous availability, multi-instance write safety, backup restoration, disaster-recovery acceptance, or regulatory certification. The reported Render topology is one instance; no multi-instance claim is made.

The v2.4.2 documentation/version PR is a separate release candidate. Do not report v2.4.2 as production until its checks pass, it is merged, Render deploys the exact merge commit, and production /version and /readyz are rechecked.

---

## Historical validation record — 2026-12-09


**Historical evidence date:** 2026-12-09  
**Repository:** `stickneycorey1-source/Lucid-Truth-Audit-`  
**Latest main commit observed:** `eef01979168fbd790fee8ad37d3d6364dfc77dd9` (documentation-only). The application security fix included in this source tree was introduced in `1521b02d86c194d429a1358369baa571edf9ece8`.

## Executive summary

The latest recorded main commit has six successful GitHub Actions workflows and is reported by Render as deployed with status `live`. Limited live Turso preview checks verified both remote stores and their recorded chains. Production Turso activation is not verified.

**No performance benchmark baseline is currently published.** CodSpeed returned no enabled repositories for this account, and no CodSpeed runs are available for LTA. Functional CI results and a small staging request check must not be represented as latency, throughput, memory, or scalability benchmarks.

## CI evidence

All six workflows completed successfully for deployed main commit `eef0197`:

| Workflow | Run | Result |
|---|---:|---|
| Truvell CI | [run 48252676739](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676739) | Success |
| pytest | [run 48252676434](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676434) | Success |
| Security & Audit Test Suite | [run 48252676685](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676685) | Success |
| CI — Pytest & Branch Coverage | [run 48252676426](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676426) | Success |
| CodeQL Advanced | [run 48252676415](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676415) | Success |
| GitHub Pages | [run 48252676449](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48252676449) | Success |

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

Render reports latest deployment `dep-dccg7euk1f9s73ad9aq0` as `live` on main commit `eef01979168fbd790fee8ad37d3d6364dfc77dd9` (documentation-only). The deployed source includes the application security fix introduced in `1521b02d86c194d429a1358369baa571edf9ece8`.

Fresh production fetches on 2026-12-09 returned:
- Homepage: fetched successfully; title `Truvell | Evidence before assurance`.
- Discovery resources: `/glossary`, `/index.md`, `/llms.txt`, and `/llms-full.txt` fetched successfully.
- Hosting: Render reports the service on the Free plan with one instance; this is not a high-availability or multi-instance configuration.
- `/healthz`: `{"status":"ok","service":"lucid-truth-audit","version":"2.4.0","policies_loaded":4}`.
- `/readyz`: `{"ready":true,"database_ok":true,"ledger_ok":true,"hmac_audit_ok":true,"rate_limiter_ok":true,"rate_limiter_shared":true,"policies_loaded":4,"version":"2.4.0"}`.
- `/glossary`: fetched successfully and returned the published terminology glossary.
- `/openapi.json`: HTTP 404, expected because the public OpenAPI schema is intentionally disabled and an existing security test requires that boundary.

These observations establish that the checked public homepage, liveness, readiness, and glossary routes responded during this probe. They do not establish multi-instance storage safety, backup recovery, or production Turso activation. No production storage mode or secret was changed during these checks.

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

## Agent readability validation — production scan

A fresh production scan at [scan UaasLkHLIX](https://agent-ready.dev/scan/UaasLkHLIX) completed on 2026-12-09: **79/100 — Good**, `llms.txt` **100/100**, accessibility **100/100**. The root-page findings identify metadata and discovery opportunities. The scanner's public OpenAPI recommendation is intentionally not adopted because LTA keeps `/openapi.json` disabled as an established security boundary.

Scanner scores are point-in-time agent-readability measurements only. They do not establish security, correctness, legal compliance, or operational durability. Preserve the disabled public OpenAPI route and direct agents to the maintained Markdown API reference.
