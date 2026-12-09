---
title: Lucid-Truth-Audit | Evidence before assurance
description: Evidence-oriented AI security and governance gateway for LLM applications.
dateModified: 2026-12-09
last_updated: 2026-12-09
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

## Current validation snapshot — 2026-12-09

Render reports latest deployment `dep-dccg7euk1f9s73ad9aq0` as `live` on main commit `eef01979168fbd790fee8ad37d3d6364dfc77dd9`. This is a documentation-only commit that includes the application security fix introduced in `1521b02d86c194d429a1358369baa571edf9ece8`. All six GitHub Actions workflows passed on `eef0197`: pytest, LTA CI, CodeQL, GitHub Pages, Security & Audit, and branch coverage.

Production checks fetched the homepage, glossary, `/index.md`, `/llms.txt`, and `/llms-full.txt`. `/healthz` returned `status: ok`; `/readyz` returned `ready: true` with database, ledger, HMAC audit, and shared rate-limiter checks true. `/openapi.json` returned 404 by design. Render reports a Free plan and one instance.

Turso preview checks remain separate: 9 primary-ledger entries and 2 HMAC entries verified, including checkpoint creation and verification. Five concurrent benign guard requests returned HTTP 200 on one preview instance only. Two-instance concurrency, controlled failure/recovery, formal restart/redeploy acceptance, backup recovery, and production Turso activation remain unverified. SQLite remains the production storage assumption. No CodSpeed performance run is connected and no latency/throughput baseline is published.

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

See the full [sitemap](/sitemap.md) for all public pages and technical resources.
