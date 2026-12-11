# LTA Documentation

This index describes the maintained documentation for the current application build. The application source currently reports version 2.4.1; the latest published GitHub release tag remains v2.4.0.

## Start here

| Document | Audience | Contents |
|---|---|---|
| [Product overview](OVERVIEW.md) | Everyone | Purpose, product components, intended users, and assurance boundaries |
| [Architecture](ARCHITECTURE.md) | Engineering and security | Request path, trust boundaries, audit integrity, storage, readiness |
| [API reference](API_REFERENCE.md) | Integrators | Routes, access roles, and behavior |
| [Testing and CI](TESTING.md) | Maintainers | Local test commands, workflow scope, and evidence interpretation |
| [Environment and credential boundaries](ENVIRONMENT_CONFIGURATION.md) | Operators and maintainers | Production, staging, CI, and preview secret scopes and safe change sequence |
| [Security review — 2026-12-10](SECURITY_REVIEW_2026-12-10.md) | Security reviewers | Scoped static review of HMAC key rotation and deployment risks |
| [Validation and benchmarks](VALIDATION_AND_BENCHMARKS.md) | Engineering leadership and operators | CI runs, Render deployment evidence, Agent Ready results, and open gates |
| [Release notes — application build 2.4.1](RELEASE_NOTES_v2.4.1.md) | Maintainers and users | Deployed changes and publication boundary |

## Operational and product references

| Document | Contents |
|---|---|
| [Policy packs](POLICY_PACKS.md) | Policy-pack purpose and configuration |
| [Inquiry privacy](INQUIRY_PRIVACY.md) | Public inquiry and privacy behavior |
| [Remote Turso storage](TURSO_REMOTE_STORAGE.md) | Remote primary and HMAC database configuration |
| [Turso validation record](TURSO_REMOTE_STORAGE_VALIDATION.md) | Historical preview evidence and production boundary |
| [Business Simulation Lab 3.0](BUSINESS_SIMULATION_LAB_3_0.md) | Synthetic business simulation overview |
| [Pricing and licensing](PRICING.md) | License and pricing information |
| [Architecture decision record](architecture/ADR-signed-evaluator-execution-receipts.md) | Signed evaluator execution receipt design decision |

## Repository-level policies

- [README](../README.md) — project introduction, badges, current status, quickstart.
- [Security policy](../SECURITY.md) — private vulnerability disclosure and security responsibilities.
- [Agent instructions](../AGENTS.md) — repository contribution and agent operating constraints.
- [License](../LICENSE) — Apache License 2.0.

## Evidence discipline

A workflow badge reports the latest state of that workflow on its configured branch. A passing workflow does not prove every test ran or that a production integration is healthy. A live deployment status does not prove database durability, historical cryptographic integrity, backup restoration, or regulatory compliance. See the dated validation and review records for exact scope and limitations.
