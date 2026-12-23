# Truvell v2.4.3 — patch release

**Status:** Deployed to production; read-only API verification completed 2026-12-23 (`860d27c`).
**Previous production baseline:** `v2.4.2`
**Target runtime version:** `2.4.3`

## Summary

This patch release packages PR #84 (`fix: require durable audit intent before provider execution`), strengthening pre-execution audit durability, hash-chain verification scope, and startup configuration validation. Read-only checks on 2026-12-23 confirmed `/healthz`, `/readyz`, and `/version` (`860d27c`) report `2.4.3`.

## Security and reliability changes

- Require a durable `EXECUTE_PENDING` write-ahead audit event to be committed before upstream provider calls are executed.
- Fail closed with HTTP `503` and `audit.pre_execution_unavailable` if the pre-execution audit append fails.
- Enforce global hash-chain verification even for tenant-scoped audit queries.
- Tighten startup validation to reject missing, malformed, empty, duplicate, or unconfigured policy packs and duplicate tenant credentials.
- Add regression coverage for pre-execution durable audit intent, fail-closed denial, global hash-chain verification, and startup validation rules.

## Documentation and release hygiene

- Prepare release notes, changelog entry, README status note, and target runtime version bump to `2.4.3` on the release candidate branch.
- Keep Production `2.4.2` intact as the active deployed release state until `v2.4.3` is deployed and verified.

## Validation gates

- PR #84 is merged to `main` ahead of the deployed Production `2.4.2` release.
- Candidate release documentation and version bump require PR review, CI verification, production deployment, and post-deploy read-only health, readiness, and version checks before updating the published production baseline.

## Known limitation

If the final outcome audit append fails after an upstream provider call has already executed, the external side effect cannot be rolled back by the gateway.

## Known boundaries

This release candidate does not itself establish independent security certification, regulatory conformity, multi-region resilience, disaster-recovery acceptance, a contractual SLA, or a zero-retention guarantee across all providers and infrastructure.
