---
title: Lucid-Truth-Audit | Evidence before assurance
description: Evidence-oriented AI security and governance gateway for LLM applications.
dateModified: 2026-12-08
last_updated: 2026-12-08
last_updated: 2026-12-08
---

# Lucid-Truth-Audit

> Evidence before assurance. A Python/FastAPI gateway for authenticated request controls, policy evaluation, tenant-scoped governance records, and verifiable audit metadata around applications using large language models.

## Platform capabilities

- API-key authentication and tenant-aware authorization.
- Request validation, normalization, policy evaluation, and configured redaction.
- Optional shadow ingestion designed to retain request digests and risk metadata rather than raw prompt text.
- SHA-256-linked audit records, chain verification, and optional HMAC audit events/checkpoints.
- Governance inventory, policy, requirement-catalogue, and applicability-assessment interfaces.
- Health, readiness, and Prometheus metrics endpoints.

## Current validation snapshot — 2026-12-08

Six GitHub Actions workflows passed on main commit 5444842. Render reports the commit deployed/live. Turso preview checks verified 9 primary-ledger entries and 2 HMAC entries, including checkpoint creation and verification. Five concurrent benign guard requests returned HTTP 200 on one preview instance. This does not establish multi-instance concurrency.

Production Turso activation is not verified; SQLite remains the production assumption. The latest external production fetch probe returned HTTP 503 for the homepage and health/readiness endpoints, so production endpoint health needs a fresh direct recheck. No CodSpeed performance run is connected and no latency/throughput baseline is published.

## Important limits

A hash or signature supports integrity verification under its threat model; it does not prove factual truth, source authority, completeness, legal currency, or correct interpretation. LTA does not certify EU AI Act compliance or replace legal review.

## Documentation

- [README and quickstart](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/README.md)
- [API reference](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/API_REFERENCE.md)
- [Architecture](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/ARCHITECTURE.md)
- [Validation and benchmarks](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/VALIDATION_AND_BENCHMARKS.md)
- [Turso validation record](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/TURSO_REMOTE_STORAGE_VALIDATION.md)
- [Open release gates](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50)

## Site map

- [Project website](https://lucid-truth-audit.onrender.com/)
- [Terminology glossary](https://lucid-truth-audit.onrender.com/glossary)
- [LLM index](https://lucid-truth-audit.onrender.com/llms.txt)
- [XML sitemap](https://lucid-truth-audit.onrender.com/sitemap.xml)


## Sitemap

See the full [sitemap](/sitemap.md) for all public pages and technical resources.
