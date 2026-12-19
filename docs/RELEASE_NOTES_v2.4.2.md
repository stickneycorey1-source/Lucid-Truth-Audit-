# Truvell v2.4.2 — production patch release

**Status:** Deployed to production; live API verification completed 2026-12-19.  
**Previous production baseline:** v2.4.1  
**Production commit:** `17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d`  
**Render deployment:** `dep-dciel6ff3r2c73bqj1eg` (live)  
**Target runtime version:** 2.4.2

## Summary

This patch packages Unicode prompt-injection canonicalization hardening and a documentation/version consistency refresh.

## Security change

- Canonicalize input before security-sensitive policy evaluation.
- Normalize Unicode compatibility forms and address selected invisible and bidirectional formatting characters.
- Fold selected homoglyph and leetspeak variants for injection-pattern detection.
- Inspect supported decoded representations for obfuscated injection indicators.
- Add regression coverage for zero-width and bidirectional override examples.

These checks are defense in depth. They do not guarantee detection of all prompt injection, adversarial Unicode, encoded payloads, or malicious instructions.

## Documentation and release hygiene

- Record the verified production commit and deployment in the README, changelog, and this release record.
- Publish a navigable documentation set for architecture, API, deployment, security/data handling, governance, operations, pricing, contribution, and licensing.
- Clarify the existing Apache 2.0 license and separate trademark rights.
- Update the active runtime version and matching tests to 2.4.2.

## Validation gates

- The release PR #82 was merged to `main` at commit `17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d`.
- Six GitHub Actions workflows on the merge commit completed successfully.
- Render reports deployment `dep-dciel6ff3r2c73bqj1eg` as `live` on the exact merge commit.
- Live `/healthz` returned `status=ok`, version `2.4.2`, and four loaded policy packs.
- Live `/readyz` returned `ready=true`, with database, ledger, HMAC audit, and shared rate-limiter checks healthy.
- Live `/version` returned commit `17b942a` and `environment=production`.

These checks are point-in-time deployment evidence. They do not constitute a continuing uptime guarantee or independent security certification.

## Known boundaries

This release does not itself establish independent security certification, regulatory conformity, multi-region resilience, disaster-recovery acceptance, a contractual SLA, or a zero-retention guarantee across all providers and infrastructure.

Pricing remains a proposal until commercial approval and billing/metering readiness are complete.
