# ADR-0001: Two Truvell interfaces backed by one governance platform

- **Status:** Accepted as the product direction; implementation pending
- **Date:** 2026-12-23
- **Decision owners:** Truvell product and engineering
- **Related architecture:** [Truvell AI platform architecture](../PLATFORM_ARCHITECTURE.md)

## Context

Truvell is evolving from an AI security and compliance gateway into a complete AI platform. The existing Lucid-Truth-Audit (LTA) codebase provides the governance foundation and must be preserved. The product needs distinct consumer and enterprise experiences without duplicating security and compliance enforcement.

## Decision

Build two separate customer-facing interfaces:

1. **Truvell Public** — consumer AI workspace.
2. **Truvell Business** — enterprise AI workspace.

Both use one shared **Lucid-Truth-Audit governance plane** for identity/tenant authorization, policy enforcement, input/output inspection, pre-execution audit intent, controlled provider dispatch, evidence persistence, and verification.

No interface may call a model provider directly or implement a bypass around LTA's required enforcement path.

## Options considered

### Option A — One combined interface

- **Pros:** Lower initial UI and deployment complexity.
- **Cons:** Consumer and enterprise permissions, workflows, privacy expectations, and administration become entangled.

### Option B — Two independent products with duplicated governance

- **Pros:** Each product can evolve independently.
- **Cons:** Enforcement logic drifts, controls become inconsistent, and assurance becomes harder to verify.

### Option C — Two interfaces, one shared governance foundation (selected)

- **Pros:** Distinct product experiences; one enforcement contract; reusable security improvements; consistent evidence model.
- **Cons:** Requires disciplined API boundaries, tenant isolation, shared-service availability planning, and compatibility management.

## Consequences

### Positive

- LTA remains the core technical asset and is not rewritten.
- Public and Business can evolve their UX and product workflows independently.
- Governance policy and evidence controls have one authoritative implementation.
- Independent evaluation can test the shared control plane once and verify both product integrations.

### Negative / risks

- A shared governance outage can affect both products; availability and recovery become critical.
- A flaw in shared authorization or tenancy can affect both interfaces.
- Product teams must not create hidden provider routes or duplicate enforcement.
- Shared interfaces require versioned contracts and backward-compatibility tests.

## Guardrails

- Server-side tenant scoping for all data and evidence.
- Provider credentials remain server-side.
- Fail closed if required pre-execution audit persistence fails.
- Treat cryptographic integrity as evidence integrity, not proof of factual truth.
- Do not claim legal compliance, certification, or hallucination-free output from the architecture alone.
- Keep planned features distinct from implemented and tested capabilities.

## Follow-up

1. Revalidate the existing LTA v2.4.3 baseline.
2. Define versioned governance request/decision/dispatch/evidence contracts.
3. Build a mock-provider vertical slice used by both interfaces.
4. Add cross-tenant isolation and fail-closed dispatch tests.
5. Select identity and first live provider only after the threat model and data-flow review.
