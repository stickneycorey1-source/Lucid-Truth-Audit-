# Changelog

All notable changes to Truvell / Lucid-Truth-Audit are recorded here. Dates are UTC where known.

## [Unreleased] — v2.5.0 planning target

The next release scope is not finalized or released. Candidate work includes:
- Durable pre-provider audit intent and fail-closed provider execution gate, retained from PR #84 and integrated into draft PR #86.
- Signed evaluator evidence, transactional nonce/evidence-ID replay protection, and primary-to-secondary HMAC audit linkage, selectively integrated into draft PR #86 from PR #80.
- Draft PR #86 is not merged or deployed; PR #84 and PR #80 remain separate open source workstreams until the consolidated integration is validated.
- Any follow-on integration, security, compatibility, documentation, and regression fixes accepted during release validation.

Do not treat these planned items as available in the production v2.4.2 deployment.

## [2.4.2] — production, 2026-12-18

- Harden Unicode prompt-injection canonicalization against selected invisible/bidirectional characters, compatibility forms, homoglyphs, leetspeak variants, and supported decoded representations.
- Add regression tests for Unicode-obfuscated injection attempts.
- Overhaul product documentation, API guidance, deployment instructions, security/data-handling notes, governance boundaries, operations runbook, and pricing proposal.
- Align runtime version reporting and tests with v2.4.2.
- Production Render deployment recorded live on commit `17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d`.
- Six GitHub Actions workflows were reported successful for the production commit.
- Post-deployment HTTP verification is not recorded here; see the operations runbook for the remaining runtime verification procedure.

See [v2.4.2 release record](docs/RELEASE_NOTES_v2.4.2.md).

## [2.4.1] — previous production baseline, 2026-12-18

- Centralize active runtime version reporting.
- Harden policy-pack regex validation to fail closed on malformed configured patterns.
- Superseded by v2.4.2.

See [v2.4.1 release record](docs/RELEASE_NOTES_v2.4.1.md).
