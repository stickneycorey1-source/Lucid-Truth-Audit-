---
title: Truvell | Evidence before assurance
description: Evidence-oriented AI security and governance gateway for LLM applications.
dateModified: 2026-12-19
last_updated: 2026-12-19
softwareVersion: 2.4.2
---

# Truvell

> Evidence before assurance. A Python/FastAPI gateway for authenticated request controls, policy evaluation, tenant-scoped governance records, and verifiable audit metadata around applications using large language models.

**Current production release: v2.4.2** — deployed and verified through read-only production health, readiness, and runtime-version checks on 2026-12-19. The hosting platform reported the deployment live and aligned with GitHub `main` at verification time.

**Latest GitHub release: v2.4.3** — tagged and published as Latest on GitHub; live production deployment verification is pending and v2.4.2 remains the last verified production baseline. See [docs/RELEASE_NOTES_v2.4.3.md](docs/RELEASE_NOTES_v2.4.3.md).

## Platform capabilities

- API-key authentication and tenant-aware authorization.
- Request validation, Unicode canonicalization, policy evaluation, and configured redaction.
- Optional shadow ingestion designed to retain request digests and risk metadata rather than raw prompt text.
- SHA-256-linked audit records, chain verification, and optional HMAC audit events/checkpoints.
- Governance inventory, policy, requirement-catalogue, and applicability-assessment interfaces.
- Health, readiness, version, and Prometheus metrics endpoints.

## Current production verification — 2026-12-19

Read-only checks on the production API returned healthy service and readiness responses and the expected runtime version, 2.4.2. The hosting platform reported the production deployment live and aligned with GitHub `main` at the time of verification. These are point-in-time observations, not an uptime or durability guarantee, independent security certification, or legal conformity assessment. One Render instance is reported; multi-instance availability, backup restoration, and disaster-recovery acceptance are not established.

## Important limits

A hash or signature supports integrity verification under its threat model; it does not prove factual truth, source authority, completeness, legal currency, or correct interpretation. LTA does not certify EU AI Act compliance or replace legal review.

## Documentation

- [Documentation index](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/README.md)
- [README and quickstart](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/README.md)
- [API reference](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/API_REFERENCE.md)
- [Architecture](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/ARCHITECTURE.md)
- [Deployment guide](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/DEPLOYMENT.md)
- [Security and data handling](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/SECURITY_AND_DATA_HANDLING.md)
- [Governance and assurance](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/GOVERNANCE_AND_ASSURANCE.md)
- [Pricing proposal](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/PRICING.md)
- [Validation and benchmarks](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/VALIDATION_AND_BENCHMARKS.md)
- [v2.4.2 release record](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/RELEASE_NOTES_v2.4.2.md)
- [Turso validation record](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/TURSO_REMOTE_STORAGE_VALIDATION.md)
- [Open release gates](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50)
- [License](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/LICENSE)

## Public site resources

- [Project website](https://truvell.live/)
- [Terminology glossary](https://truvell.live/glossary)
- [LLM index](https://truvell.live/llms.txt)
- [Expanded LLM context](https://truvell.live/llms-full.txt)
- [XML sitemap](https://truvell.live/sitemap.xml)
- [Markdown sitemap](https://truvell.live/sitemap.md)
