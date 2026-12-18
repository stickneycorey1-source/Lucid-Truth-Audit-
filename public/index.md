---
title: Truvell | Evidence before assurance
description: Evidence-oriented AI security and governance gateway for LLM applications.
dateModified: 2026-12-18
last_updated: 2026-12-18
---

# Truvell

> Evidence before assurance. A Python/FastAPI gateway for authenticated request controls, policy evaluation, tenant-scoped governance records, and verifiable audit metadata around applications using large language models.

## Platform capabilities

- API-key authentication and tenant-aware authorization.
- Request validation, normalization, policy evaluation, and configured redaction.
- Optional shadow ingestion designed to retain request digests and risk metadata rather than raw prompt text.
- SHA-256-linked audit records, chain verification, and optional HMAC audit events/checkpoints.
- Governance inventory, policy, requirement-catalogue, and applicability-assessment interfaces.
- Health, readiness, and Prometheus metrics endpoints.

## Current production verification — 2026-12-18

Production release verification on 2026-12-18: Render deployment dep-dciebjvb9u1s73d5il70 completed successfully and is live on commit 715f20e80f73b9f5253cc1c63c9aa3e1b927fdb9. The production /version endpoint reported commit 715f20e and environment production. Read-only checks on both api.truvell.live and the Render service returned /readyz ready=true, database_ok=true, ledger_ok=true, hmac_audit_ok=true, rate_limiter_ok=true, rate_limiter_shared=true, and policies_loaded=4. /healthz returned HTTP 200. This is point-in-time evidence; it does not establish multi-instance availability, disaster recovery, backup restoration, or regulatory certification.

## Important limits

A hash or signature supports integrity verification under its threat model; it does not prove factual truth, source authority, completeness, legal currency, or correct interpretation. LTA does not certify EU AI Act compliance or replace legal review.

## Documentation

- [Documentation index](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/README.md)
- [Deployment guide](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/DEPLOYMENT.md)
- [Security and data handling](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/SECURITY_AND_DATA_HANDLING.md)
- [Governance and assurance](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/GOVERNANCE_AND_ASSURANCE.md)
- [Pricing proposal](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/PRICING.md)
- [License](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/LICENSE)

- [README and quickstart](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/README.md)
- [API reference](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/API_REFERENCE.md)
- [Architecture](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/ARCHITECTURE.md)
- [Validation and benchmarks](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/VALIDATION_AND_BENCHMARKS.md)
- [Turso validation record](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/TURSO_REMOTE_STORAGE_VALIDATION.md)
- [Open release gates](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50)

## Site map

- [Project website](https://truvell.live/)
- [Terminology glossary](https://truvell.live/glossary)
- [LLM index](https://truvell.live/llms.txt)
- [XML sitemap](https://truvell.live/sitemap.xml)


## Sitemap

See the full [sitemap](/sitemap.md) for all public pages and technical resources.
