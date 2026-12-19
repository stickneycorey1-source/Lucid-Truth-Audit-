# Truvell v2.4.2 — production release record

**Status:** Deployed to production on Render.  
**Previous production baseline:** v2.4.1  
**Production runtime version:** 2.4.2  
**Production commit:** `17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d`  
**Recorded Render deployment:** `dep-dciel6ff3r2c73bqj1eg`

## Summary

v2.4.2 packages Unicode prompt-injection canonicalization hardening and a documentation/version consistency refresh.

## Security change

- Canonicalize input before security-sensitive policy evaluation.
- Normalize Unicode compatibility forms and address selected invisible and bidirectional formatting characters.
- Fold selected homoglyph and leetspeak variants for injection-pattern detection.
- Inspect supported decoded representations for obfuscated injection indicators.
- Add regression coverage for zero-width and bidirectional override examples.

These checks are defense in depth. They do not guarantee detection of all prompt injection, adversarial Unicode, encoded payloads, or malicious instructions.

## Release evidence

- Render recorded the deployment as live on production commit `17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d`.
- Six GitHub Actions workflows were reported successful for that production commit.
- Runtime version is `2.4.2` in `lta/app.py`.
- **Post-deployment HTTP verification is not recorded as completed:** `/healthz`, `/readyz`, and `/version` have not been independently probed for this release record.

Deployment status and CI success are not substitutes for live endpoint verification, backup restoration, multi-instance testing, or disaster-recovery acceptance.

## Known boundaries

This release does not establish independent security certification, regulatory conformity, multi-region resilience, disaster-recovery acceptance, a contractual SLA, or a zero-retention guarantee across all providers and infrastructure.

Pricing remains a proposal until commercial approval and billing/metering readiness are complete.

v2.5.0 remains a planned release target. Draft PR #86 signed-evidence functionality is not included in v2.4.2 and is not deployed.