# Validation and Benchmarks

**Evidence date:** 2026-12-10  
**Repository:** stickneycorey1-source/Lucid-Truth-Audit-  
**Main commit:** c14aebeeb1d352ae6011d069395e60c8e351542d  
**Application version in source:** 2.4.1

## Executive summary

The HMAC key-rotation changes from PR #65 are merged into main. Render reports deployment dep-dcd5mv3m8hqs73e0ap00 for commit c14aebe as live. Six push-triggered GitHub Actions workflows completed successfully for that exact commit.

This evidence does not establish that every test in the repository ran, that the manual Turso staging workflow passed on this exact commit, that production uses Turso, or that production backups and multi-instance recovery have been validated.

No measured latency, throughput, memory, or scalability baseline is published.

## Main-commit CI evidence

All six listed workflows completed with conclusion success for c14aebe on 2026-12-10:

| Workflow | Run | Result |
|---|---:|---|
| Lucid-Truth-Audit CI | [48500200762](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200762) | Success |
| pytest | [48500200671](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200671) | Success |
| Security & Audit Test Suite | [48500200821](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200821) | Success |
| CI — Pytest & Branch Coverage | [48500200702](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200702) | Success |
| CodeQL Advanced | [48500200698](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200698) | Success |
| GitHub Pages | [48500200722](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200722) | Success |

The main CI workflow runs Node simulator tests, pip-audit, its configured pytest/coverage selection, a Docker build, and endpoint-gap tests. Separate workflows run pytest, security-focused tests, coverage, CodeQL, and Pages. Consult the workflow YAML and run artifacts for exact selection, logs, and generated reports. A green workflow is not proof that all tests or all deployment paths were exercised.

## HMAC rotation change review evidence

PR #65, “Fix HMAC audit verification across key rotation,” merged in commit c14aebe. The reviewed diff:
- Adds a bounded historical HMAC verification keyring.
- Keeps the active key as the signer for new events and checkpoints.
- Verifies retained event MACs and checkpoints against the active and configured historical keys.
- Rejects short keys and limits prior verification keys to 10.
- Adds regression coverage for old event history, old checkpoints, unrelated keys, and short verification keys.
- Adds staging preflight and keyring configuration handling.

The focused static review is recorded in [SECURITY_REVIEW_2026-12-10.md](SECURITY_REVIEW_2026-12-10.md). The six main workflows passed; this is not a substitute for production historical-record verification.

## Render deployment evidence and configuration drift

Render connector evidence for the production service reported:
- Deployment ID: dep-dcd5mv3m8hqs73e0ap00.
- Deployment status: live.
- Deployed commit: c14aebeeb1d352ae6011d069395e60c8e351542d.
- Service branch: main.
- Service runtime: Python.
- Plan: Free.
- Instance count: 1.
- Health check path configured in service metadata: /healthz.

**Configuration drift:** the repository render.yaml describes a Docker runtime, Starter plan, and persistent disk mounted at /var/data. The live service metadata reported Python runtime, Free plan, and one instance. The live service response did not establish a persistent disk attachment. Reconcile the blueprint and actual service configuration before claiming the blueprint's disk, plan, or runtime properties are active.

The production health and readiness endpoints could not be independently retrieved by the web checker during this documentation pass. The Render deployment status is confirmed live, but no fresh HTTP body is asserted in this record.

## Agent Ready scan

A public scan of https://lucid-truth-audit.onrender.com completed on 2026-12-10:

| Measure | Result |
|---|---:|
| Vercel Agent Readability | 79/100 (Good) |
| llms.txt | 100/100 |
| Accessibility | 100/100 |
| Pages scanned | 3 |
| Percentile in scanner corpus | 87th |

The scan found llms.txt, robots.txt, sitemap resources, AGENTS.md, HTTPS, and content parity. Root-page findings include missing canonical metadata, Open Graph title/description, JSON-LD, and a Markdown mirror. The scan did not find a root OpenAPI schema. LTA intentionally disables public OpenAPI publication; that scanner finding is an explicit design trade-off, not an automatic instruction to expose the schema.

[View scan details](https://agent-ready.dev/scan/PnWO2-Z3p-).

## Turso staging and production boundary

The earlier PR #47 staging validation record documents separate preview primary-ledger and HMAC stores, successful preview chain/checkpoint checks, and limited single-instance request checks. Those historical results are not production evidence and do not establish multi-instance concurrency.

The most recent manual Turso staging run visible before PR #65 was run 48484747299 and concluded failure on an earlier commit. The subsequent PR #65 head and main commit had green standard CI, but no successful manual Turso staging run on c14aebe is asserted here. Do not mark the manual staging gate passed based only on the six push workflows.

Production Turso activation remains unverified. Confirm effective environment values and runtime diagnostics without exposing secrets. Keep primary and HMAC databases distinct.

## Performance benchmark status

No CodSpeed repository or run is connected to LTA. No measured p50/p95/p99 latency, requests per second, error-rate curve, CPU profile, memory profile, or multi-instance scaling result is available for publication.

The following are functional integration checks, not performance benchmarks:
- A previous preview run sent five benign mock-provider guard requests and received HTTP 200 on one application instance.
- A previous controlled rate-limit check allowed the configured first five requests and rejected the sixth for an isolated test tenant.

Do not infer throughput, sustainable concurrency, tail latency, capacity, or production performance from these checks.

## Required next validation gates

1. Reconcile Render service configuration with render.yaml; verify runtime, plan, disk, mount path, and effective environment.
2. Run the manual Turso staging workflow on the current main commit using isolated staging resources.
3. Verify existing HMAC history before any staging writer appends new test events.
4. Verify full primary and HMAC chains and retained checkpoints after key rotation.
5. Exercise multi-instance concurrent append/read-back against both stores.
6. Exercise controlled database outage, recovery, restart persistence, and backup restoration.
7. Establish a reproducible performance baseline in isolated staging before publishing performance claims.
