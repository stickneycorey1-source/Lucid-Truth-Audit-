# Changelog

All notable changes to Truvell / Lucid-Truth-Audit are recorded here. Dates are UTC where known.

## [2.4.2] — production release, 2026-12-19

- Harden Unicode prompt-injection canonicalization against selected invisible/bidirectional characters, compatibility forms, homoglyphs, leetspeak variants, and supported decoded representations.
- Add regression tests for Unicode-obfuscated injection attempts.
- Expand product documentation, API guidance, deployment instructions, security/data-handling notes, governance boundaries, operations runbook, and pricing proposal.
- Align runtime version reporting and tests with v2.4.2.
- Deploy production release on commit `17b942ad7f5cfa7c91cbcfd938b0caa9bac3c63d` (Render deployment `dep-dciel6ff3r2c73bqj1eg`).
- Verify live `/healthz`, `/readyz`, and `/version` endpoints on 2026-12-19; readiness reports database, ledger, HMAC audit, and shared rate limiter healthy, with four policy packs loaded.
- Confirm the runtime `/version` response reports commit `17b942a` and `environment=production`.

See [v2.4.2 release record](docs/RELEASE_NOTES_v2.4.2.md).

## [2.4.1] — production baseline, 2026-12-18

- Centralize active runtime version reporting.
- Harden policy-pack regex validation to fail closed on malformed configured patterns.
- Production deployment verified on commit 715f20e80f73b9f5253cc1c63c9aa3e1b927fdb9.
- Read-only readiness checks on the Render service and API domain reported healthy database, ledger, HMAC audit, and shared rate-limiter status, with four policy packs loaded.

See [v2.4.1 release record](docs/RELEASE_NOTES_v2.4.1.md).
