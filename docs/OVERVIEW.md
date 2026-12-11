# Lucid-Truth-Audit — Product Overview

**Application version in current main:** 2.4.1  
**Deployed source commit:** c14aebeeb1d352ae6011d069395e60c8e351542d  
**Published GitHub release tag:** v2.4.0

## One-sentence description

Lucid-Truth-Audit (LTA) is an application-layer AI security and governance service combining configurable LLM request controls, tenant-scoped governance records, and cryptographically verifiable audit metadata.

## The problem it addresses

LLM applications often need more than a model API call: request validation, policy enforcement, sensitive-data handling, traceable decisions, system inventories, and evidence that can be reviewed later. LTA provides technical interfaces for selected parts of this work in one service.

## Product components

1. **Guard API:** accepts a single input and evaluates it against configured policy controls.
2. **Chat-completions gateway:** provides an OpenAI-style route through configured provider and policy handling.
3. **Shadow ingestion:** evaluates a supplied prompt and records its digest and related evaluation metadata without passing the raw prompt to the audit ledger.
4. **Audit ledger:** stores structured records linked by SHA-256 hashes; version-2 entries bind the canonical provenance JSON digest into the entry hash.
5. **Optional HMAC audit:** records tenant-scoped events and creates/verifies checkpoints when configured; key rotation supports prior verification keys without signing new events with retired keys.
6. **Governance register:** stores tenant-scoped AI systems, versions, and applicability assessments against shared, release-aware requirements.
7. **Governance console:** provides a read-only browser view of systems, requirements, and administrative audit-chain verification.

## Intended users

- Developers integrating policy controls into LLM applications.
- Security and platform teams operating model gateways.
- AI governance and risk teams maintaining system inventories and assessment evidence.
- Auditors and technical reviewers examining records and control operation.

LTA does not replace a security operations program, model evaluation program, identity governance platform, legal counsel, or independent auditor.

## Deployment model

The repository provides a Python/FastAPI application and Docker/Render configuration. The live Render service metadata observed on 2026-12-10 reported a Python runtime, Free plan, and one instance, while the repository blueprint describes a Docker service, Starter plan, and persistent disk. This configuration drift must be reconciled before relying on the blueprint as a description of the production service.

The current production storage backend must be established from effective runtime configuration and diagnostics. Do not infer Turso activation from staging evidence or a healthy readiness response. A production deployment requires persistent storage, secret management, TLS, network controls, backups, monitoring, and tested recovery procedures.

## Evidence principles

- Distinguish system-generated records from operator assertions and externally sourced evidence.
- Preserve source, timestamp, version, and provenance context where available.
- Treat requirement catalogues as versioned data that require authoritative sourcing and legal review.
- Treat cryptographic verification as an integrity check—not a truth test.
- Preserve human review and accountability for legal and risk conclusions.
- Distinguish CI success from production configuration, operational resilience, and regulatory assessment.

## Regulatory scope

LTA can support technical evidence collection and governance workflows that an organization may map to selected EU AI Act and other framework topics. It does not decide whether the Act applies, classify a system, certify conformity, or guarantee compliance. No regulatory mapping should be relied upon until the relevant requirement source and version have been reviewed by competent personnel.

## Current links

- [Production service](https://lucid-truth-audit.onrender.com/)
- [Latest published release: v2.4.0](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.0)
- [Documentation index](README.md)
- [API reference](API_REFERENCE.md)
- [Architecture](ARCHITECTURE.md)
- [Testing and CI](TESTING.md)
- [Security review](SECURITY_REVIEW_2026-12-10.md)
- [Security policy](../SECURITY.md)
- [Pricing and licensing](PRICING.md)
