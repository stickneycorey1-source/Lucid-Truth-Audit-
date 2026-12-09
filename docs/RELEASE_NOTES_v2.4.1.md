# Lucid-Truth-Audit v2.4.1 — patch release candidate

**Status:** Proposed release candidate. This document does not announce a published GitHub release or production deployment.

## Summary

v2.4.1 is intended as a focused patch release following v2.4.0. It carries forward the fail-closed policy-regex validation hardening merged in commit `1521b02d86c194d429a1358369baa571edf9ece8` and makes the active gateway report one consistent release version.

## Changes

- Reject malformed configured blocking-regex patterns during policy initialization instead of silently skipping them.
- Validate policy-pack regexes at startup with policy-pack/file context so invalid configuration fails closed.
- Centralize the active runtime version in `lta.app`; the FastAPI metadata, `/healthz`, `/readyz`, and gateway provenance use the same `2.4.1` value.
- Add an integration assertion that checks runtime version consistency across the active production entry point and health/readiness responses.

## Validation required before publication

- All required GitHub Actions checks for the release PR must pass.
- Review the final diff and confirm no credentials, tokens, or environment-variable values are included.
- After merge and deployment, verify the deployed commit and confirm `/healthz` reports `2.4.1` and `/readyz` reports ready.
- Keep production storage configuration unchanged during this patch release.

## Known limitations and release gates

This patch candidate does **not** close the operational gates tracked in [issue #50](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50). In particular:

- Production Turso activation is not verified; SQLite remains the production storage assumption.
- True two-instance concurrent append/read verification is outstanding.
- Controlled storage outage/recovery and post-redeploy chain verification are outstanding.
- Backup restoration/recovery has not been accepted.
- No CodSpeed latency, throughput, or memory baseline is published.

Accordingly, v2.4.1 must not be marketed as enterprise general availability or as proof of multi-instance durability, backup recovery, or regulatory compliance.

## Publication

Do not create the v2.4.1 tag or GitHub release until the release PR checks pass and the maintainer approves publication. The latest published release remains [v2.4.0](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.0).
