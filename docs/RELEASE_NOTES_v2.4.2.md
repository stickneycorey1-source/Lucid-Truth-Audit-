# Truvell v2.4.2 — patch release candidate

**Status:** Candidate; not yet published or deployed.  
**Previous production baseline:** v2.4.1  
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

- Correct the production commit recorded in the README and release documentation.
- Publish a navigable documentation set for architecture, API, deployment, security/data handling, governance, operations, pricing, contribution, and licensing.
- Clarify the existing Apache 2.0 license and separate trademark rights.
- Update the active runtime version and matching tests to 2.4.2.

## Validation gates

- Required GitHub Actions checks pass on the exact PR head.
- Independent review is recorded.
- No secrets or production data are introduced.
- Runtime version tests agree with LTA_VERSION.
- After merge, Render deploys the exact merge commit.
- /healthz, /readyz, and /version are verified against production.
- Production readiness dependencies and runtime logs are reviewed.

## Known boundaries

This release does not itself establish independent security certification, regulatory conformity, multi-region resilience, disaster-recovery acceptance, a contractual SLA, or a zero-retention guarantee across all providers and infrastructure.

Pricing remains a proposal until commercial approval and billing/metering readiness are complete.
