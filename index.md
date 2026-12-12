---
title: Truvell | Evidence before assurance
description: Application-layer AI security and governance gateway with request controls and cryptographic audit evidence.
dateModified: 2026-12-11
last_updated: 2026-12-11
---

# Truvell

> Evidence before assurance. Application-layer AI request security, governance workflows, and inspectable audit evidence for applications using large language models.

## Platform capabilities

- API-key authentication and tenant-aware authorization.
- Request validation, normalization, configured policy evaluation, and sensitive-data handling.
- Guard and chat-completions gateway routes for inline evaluation.
- Optional shadow ingestion for out-of-band evaluation and digest/metadata recording.
- SHA-256-linked audit records, chain verification, provenance metadata, and optional HMAC events/checkpoints.
- Tenant-scoped AI-system inventory, version history, requirement references, and applicability assessments.
- Health, readiness, and Prometheus metrics endpoints.

## Proof of concept

The [Truvell proof-of-concept guide](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/PROOF_OF_CONCEPT.md) provides a safe, repeatable demonstration using synthetic data:

1. Record the environment, deployed commit, and version.
2. Check liveness and readiness.
3. Submit a benign synthetic request to the guard API.
4. Submit a harmless synthetic adversarial test.
5. Optionally exercise shadow ingestion and inspect explicit persistence status.
6. Verify the audit chain with an authorized administrator credential.
7. Preserve exact responses, timestamps, request identifiers, and policy metadata.

Use an isolated preview/staging environment and mock provider where possible. Never upload secrets or real personal/customer data to documentation tools.

## Current deployment observation

Render control-plane metadata observed a live deployment on branch `main`, commit `61003bffdb7d6a8460d5c702ba50f45fe52dfda5`, with one instance on the Free plan. This is deployment metadata only; it does not independently prove that all API routes, audit chains, persistence paths, backups, or security controls have passed live verification at that commit.

## Agent-readability observation

The Agent Readiness scan of [api.truvell.live](https://api.truvell.live/) returned 98/100 for agent readability, 100/100 for llms.txt, and 100/100 for accessibility. One site-level check did not find a public OpenAPI schema at a well-known location. The public schema endpoint is intentionally disabled; use the maintained [Markdown API reference](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/API_REFERENCE.md).

[View the scan report](https://agent-ready.dev/scan/8IlI2PIGpV).

## Important limits

A hash or signature supports integrity verification under its threat model; it does not prove factual truth, source authority, completeness, legal currency, or correct interpretation. A digest is not anonymization. HTTP 202 alone does not prove that a shadow event was durably persisted. A small single-instance test is not a multi-instance or performance benchmark. Truvell does not certify EU AI Act compliance or replace legal review.

## Documentation

- [README and quickstart](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/README.md)
- [API reference](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/API_REFERENCE.md)
- [Architecture and trust boundaries](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/ARCHITECTURE.md)
- [Proof of concept](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/PROOF_OF_CONCEPT.md)
- [NotebookLM source brief](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/NOTEBOOKLM_SOURCE_BRIEF.md)
- [Validation and benchmarks](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/VALIDATION_AND_BENCHMARKS.md)
- [Security policy](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/SECURITY.md)

## Site map

- [Primary website](https://truvell.live/)
- [API service](https://api.truvell.live/)
- [Health](https://api.truvell.live/healthz)
- [Readiness](https://api.truvell.live/readyz)
- [AI-readable project index](https://api.truvell.live/llms.txt)
