---
title: Truvell terminology glossary
description: Definitions for LTA architecture, security, and audit evidence terms.
permalink: /glossary/
dateModified: 2026-12-18
last_updated: 2026-12-18
---

# Truvell glossary

## Audit ledger
An append-only record store for audit events. LTA's primary ledger uses a hash-linked sequence so later verification can detect unauthorized changes to recorded entries.

## Hash chain
A sequence in which each record hash incorporates the previous record's hash. Verification checks sequence continuity and recomputes hashes. A valid chain does not prove that the original facts were true.

## HMAC
A keyed message authentication code. LTA can use HMAC to authenticate audit events and checkpoints when a separately managed secret is configured. The secret must never be committed or exposed.

## Provenance
Metadata describing the origin and context of a record, such as tenant, policy version, configuration fingerprint, and prior-chain reference. Provenance fields help reviewers trace how a decision was made; they do not independently establish source authority.

## Shadow ingestion
An optional ingestion mode intended to retain request digests and risk metadata without storing raw prompt content. Actual retention behavior depends on deployed configuration and endpoint.

## Policy pack
A named collection of configured policy rules or controls used by the gateway. Policy-pack availability and behavior depend on the deployment.

## Unicode canonicalization

Normalization and transformation of text into a consistent representation before security-sensitive inspection. Truvell uses selected Unicode normalization and handling for invisible/bidirectional formatting characters and selected homoglyph variants as defense in depth. Canonicalization does not guarantee detection of every prompt injection or adversarial encoding.

## Tenant isolation
The separation of records and operations by authenticated tenant identity. Tenant identifiers supplied by callers are not proof of a real-world person's identity.

## Readiness check
A health endpoint that reports whether required runtime dependencies and checks are ready. A successful deployment state in a hosting control plane is not a substitute for a successful readiness response.

## Staging evidence
Results collected from an isolated preview or staging environment. Staging results must not be described as proof of production configuration or behavior.

## Performance benchmark
A reproducible measurement of latency, throughput, resource use, or scaling under a defined workload. Functional test counts and a few concurrent requests are not performance benchmarks.

## Further reading

- [Architecture](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/ARCHITECTURE.md)
- [Validation and benchmarks](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/VALIDATION_AND_BENCHMARKS.md)
- [Turso validation record](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/blob/main/docs/TURSO_REMOTE_STORAGE_VALIDATION.md)


## Sitemap

See the full [sitemap](/sitemap.md) for all public pages and technical resources.
