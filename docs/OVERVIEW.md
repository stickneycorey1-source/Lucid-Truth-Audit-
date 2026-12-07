# Lucid-Truth-Audit — Product Overview

## One-sentence description

Lucid-Truth-Audit (LTA) is an application-layer AI security service that combines configurable LLM request controls, operational metrics, and cryptographically verifiable audit metadata.

## The problem it addresses

LLM applications often need more than a model API call: they need request validation, policy enforcement, sensitive-data handling, traceable decisions, system inventories, and evidence that can be reviewed later. LTA provides technical interfaces for some of these tasks in one service.

## Product components

1. **Guard API:** accepts a single input and evaluates it against configured policy controls.
2. **Chat-completions gateway:** provides an OpenAI-style route through configured provider and policy handling.
3. **Shadow ingestion:** evaluates a supplied prompt and records its digest and related evaluation metadata without sending the raw prompt to the audit ledger.
4. **Audit ledger:** stores structured audit records linked by SHA-256 hashes; version-2 entries bind the provenance JSON digest into the entry hash.
5. **Optional HMAC audit:** records tenant-scoped events and creates/verifies checkpoints when configured.
6. **Operations console:** provides browser access to health/readiness checks, policy listing, shadow evaluation, and audit tools.

An AI-system register, authoritative requirements catalogue, and applicability-assessment workflow are not implemented in the current application source; they remain planned capabilities.
## Intended users

- Developers integrating policy controls into LLM applications.
- Security and platform teams operating model gateways.
- AI governance and risk teams reviewing technical control and audit evidence; LTA does not currently provide a full system inventory or assessment register.
- Auditors and technical reviewers examining records and control operation.

LTA does not replace a security operations program, model evaluation program, identity governance platform, legal counsel, or independent auditor.

## Deployment model

The repository provides a Python/FastAPI application and Docker/Render deployment configuration. The current audit ledger and commercial inquiry store are SQLite. A production deployment requires persistent storage, secret management, TLS, network controls, backups, monitoring, and tested recovery procedures.

## Evidence principles

- Distinguish system-generated records from operator assertions and externally sourced evidence.
- Preserve source, timestamp, version, and provenance context where available.
- Treat requirement catalogues as versioned data that require authoritative sourcing and legal review.
- Treat cryptographic verification as an integrity check—not a truth test.
- Preserve human review and accountability for legal and risk conclusions.

## Regulatory scope

LTA's technical controls and audit metadata may contribute to an organization's broader AI governance evidence. The current application does not provide a full AI-system inventory, authoritative requirements catalogue, or applicability-assessment workflow. It does not decide whether the Act applies, classify a system, certify conformity, or guarantee compliance. Regulatory mappings require authoritative source review and accountable human assessment.

## Current release and links

- [Latest release: v2.4.0](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.0)
- [Live website](https://lucid-truth-audit.onrender.com/)
- [Operations console](https://lucid-truth-audit.onrender.com/dashboard)
- [API reference](API_REFERENCE.md)
- [Architecture](ARCHITECTURE.md)
- [Security policy](../SECURITY.md)
- [Pricing and licensing](PRICING.md)
