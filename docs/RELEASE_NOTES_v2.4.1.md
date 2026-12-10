# Lucid-Truth-Audit application build 2.4.1

**Build status:** Deployed from main  
**Source commit:** c14aebeeb1d352ae6011d069395e60c8e351542d  
**Render deployment:** dep-dcd5mv3m8hqs73e0ap00 — live as observed 2026-12-10  
**Published GitHub release tag:** v2.4.0 remains the latest published release.

This file documents the application version reported by source code. It does not announce a published v2.4.1 GitHub release.

## Changes in the deployed build

The current deployed source includes the v2.4.1 runtime version and the changes merged through PR #65:

- HMAC audit verification supports a bounded historical verification keyring.
- The active HMAC key signs new audit events and checkpoints.
- Configured prior keys verify retained historical event MACs and checkpoints.
- Short historical keys and keyrings larger than the configured maximum are rejected.
- Staging validation checks required configuration and verifies existing HMAC integrity before append-producing validation.
- Keyring parsing accepts an explicit JSON array and a single raw historical key for compatibility.
- Regression tests cover historical event/checkpoint verification, unrelated verification keys, and short keys.

## Validation

For source commit c14aebe, the following six push-triggered workflows completed successfully on 2026-12-10: main CI, pytest, security suite, coverage, CodeQL, and GitHub Pages. Exact run IDs are in [VALIDATION_AND_BENCHMARKS.md](VALIDATION_AND_BENCHMARKS.md).

Render reported the production deployment as live for the same commit. This confirms deployment state, not successful independent HTTP endpoint probing or cryptographic verification of every production historical record.

## Release and assurance boundaries

- The latest published GitHub release remains v2.4.0.
- A deployed application version does not automatically create a GitHub release tag.
- Production Turso activation is not verified by this document.
- Multi-instance concurrency, controlled outage/recovery, and backup restoration remain separate validation gates.
- No performance benchmark baseline is published.
- This build is not an EU AI Act conformity assessment, certification, or compliance guarantee.
