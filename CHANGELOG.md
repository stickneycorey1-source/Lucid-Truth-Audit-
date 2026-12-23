# Changelog

All notable changes to Truvell / Lucid-Truth-Audit are recorded here. Dates are UTC where known.

## [2.4.3] — GitHub release, 2026-12-20

- Require durable pre-execution audit intent (`EXECUTE_PENDING` write-ahead audit event) before upstream provider calls (PR #84: `fix: require durable audit intent before provider execution`).
- Fail closed with HTTP `503` / `audit.pre_execution_unavailable` if the pre-execution audit append fails.
- Enforce global hash-chain verification even for tenant-scoped audit queries.
- Reject missing, malformed, empty, duplicate, or unconfigured policy packs and duplicate tenant credentials during startup validation.
- Add regression coverage for the pre-execution audit gate, hash-chain verification, and startup validation rules.
- Known limitation: if the final outcome audit append fails after provider execution, the external side effect cannot be rolled back.
- Tagged and published as Latest on GitHub (target runtime version `2.4.3`); read-only production checks on 2026-12-23 verified `/healthz`, `/readyz` (`2.4.3`), and `/version` (`860d27c`).

See [v2.4.3 release notes](docs/RELEASE_NOTES_v2.4.3.md).

## [2.4.2] — production release, 2026-12-19

- Harden Unicode prompt-injection canonicalization against selected invisible/bidirectional characters, compatibility forms, homoglyphs, leetspeak variants, and supported decoded representations.
- Add regression tests for Unicode-obfuscated injection attempts.
- Expand product documentation, API guidance, deployment instructions, security/data-handling notes, governance boundaries, operations runbook, and pricing proposal.
- Align runtime version reporting and tests with v2.4.2.
- Deploy production release on the verified production commit.
- Complete read-only production health, readiness, and version checks on 2026-12-19; all returned the expected healthy service/release state.
- Confirm the hosting platform reported the production deployment live and aligned with GitHub `main` at verification time.

See [v2.4.2 release record](docs/RELEASE_NOTES_v2.4.2.md).

## [2.4.1] — production baseline, 2026-12-18

- Centralize active runtime version reporting.
- Harden policy-pack regex validation to fail closed on malformed configured patterns.
- Production deployment verified on commit 715f20e80f73b9f5253cc1c63c9aa3e1b927fdb9.
- Read-only readiness checks on the Render service and API domain reported healthy database, ledger, HMAC audit, and shared rate-limiter status, with four policy packs loaded.

See [v2.4.1 release record](docs/RELEASE_NOTES_v2.4.1.md).
