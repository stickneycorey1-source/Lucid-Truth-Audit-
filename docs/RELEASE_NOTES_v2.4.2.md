# Truvell v2.4.2 — production release record

**Status:** Deployed; Render deployment reported live.  
**Release date:** 2026-12-18  
**Production commit:** `17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d`  
**Runtime version:** `2.4.2`

## Summary

v2.4.2 is the current recorded production baseline. It packages Unicode prompt-injection canonicalization hardening, regression coverage, and the documentation/version consistency refresh.

## Security change

- Canonicalize input before security-sensitive policy evaluation.
- Normalize Unicode compatibility forms and address selected invisible and bidirectional formatting characters.
- Fold selected homoglyph and leetspeak variants for injection-pattern detection.
- Inspect supported decoded representations for obfuscated injection indicators.
- Add regression coverage for zero-width and bidirectional override examples.

These checks are defense in depth. They do not guarantee detection of all prompt injection, adversarial Unicode, encoded payloads, or malicious instructions.

## Documentation and release hygiene

- Correct the production version and commit recorded across the README, changelog, and release notes.
- Publish a navigable documentation set for architecture, API, deployment, security/data handling, governance, operations, pricing, contribution, and licensing.
- Clarify the existing Apache 2.0 license and separate trademark rights.
- Align the active runtime version and tests with 2.4.2.

## Recorded validation and deployment evidence

- Six GitHub Actions workflows were reported successful for production commit `17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d`.
- The Render deployment for that exact commit was reported `live`.
- Render is configured to auto-deploy commits to `main`.
- **Post-deployment HTTP verification is not recorded as completed here.** The production `/healthz`, `/readyz`, and `/version` endpoints still require an authorized runtime verification pass.
- No independent security certification or regulatory conformity assessment is claimed.

## Known boundaries

This release does not itself establish independent security certification, regulatory conformity, multi-region resilience, disaster-recovery acceptance, a contractual SLA, or a zero-retention guarantee across all providers and infrastructure.

Pricing remains a proposal until commercial approval and billing/metering readiness are complete.

## Next release planning

v2.5.0 is a planning target only. PR #84 (durable pre-provider audit intent) and PR #80 (signed evidence/HMAC linkage) remain separate, unmerged changes and are not part of the v2.4.2 production release. They must be integrated and revalidated before a later release can claim those capabilities.
