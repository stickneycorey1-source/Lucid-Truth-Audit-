# Truvell AI platform architecture
**Status:** Proposed platform foundation  
**Date:** 2026-12-23  
**Governance foundation:** Lucid-Truth-Audit (LTA)  
**Existing release baseline:** LTA v2.4.3 (baseline to be revalidated before platform release)

## 1. Product decision

Truvell AI will provide two distinct customer-facing products backed by one shared governance and evidence platform:

- **Truvell Public:** a consumer AI workspace.
- **Truvell Business:** an enterprise AI workspace.
- **Lucid-Truth-Audit (LTA):** the shared governance enforcement, audit-evidence, and verification foundation.

The interfaces are separate products with separate user journeys, authorization rules, data boundaries, and release controls. They do not implement independent governance engines.

## 2. Non-negotiable invariants

1. **No provider dispatch outside the governed execution path.** Every model invocation initiated by either Truvell interface must pass through LTA's authenticated policy and pre-execution audit controls.
2. **Fail closed on required control failure.** If a required policy, identity, or durable pre-execution audit dependency is unavailable, the request is not sent to an upstream provider. Return a stable, non-sensitive error.
3. **Tenant isolation is enforced server-side.** Tenant identity comes from authenticated credentials, never from an untrusted request-body field. Public users and business organizations have distinct principals, scopes, and data-access rules.
4. **Provider credentials remain server-side.** No upstream provider key is exposed to browsers, mobile clients, or end users.
5. **Evidence is not truth by itself.** Cryptographic integrity can show that recorded evidence has not changed under the stated threat model. It does not prove that the event description is true, complete, authoritative, or legally sufficient.
6. **Truthfulness claims are calibrated.** The product distinguishes sourced facts, model-generated claims, inference, uncertainty, and unverified content. It never labels an answer "verified" merely because a model or internal component says so.
7. **No compliance guarantee.** Policy packs and evidence features support governance work; they do not certify a customer, model, or deployment as legally compliant.

## 3. Logical architecture

```mermaid
flowchart TB
  subgraph UX["Separate product interfaces"]
    PUB["Truvell Public UI"]
    BUS["Truvell Business UI"]
  end
  subgraph APP["Separate application backends / BFFs"]
    PUBAPI["Public application API"]
    BUSAPI["Business application API"]
  end
  subgraph LTA["Shared Lucid-Truth-Audit governance plane"]
    ID["Identity, tenant and authorization checks"]
    POL["Canonicalization and policy evaluation"]
    IN["Input inspection and data minimization"]
    GATE["Durable pre-execution intent gate"]
    ROUTER["Controlled provider router"]
    OUT["Output inspection and evidence annotation"]
    LEDGER["Append-only audit and provenance evidence"]
    VERIFY["Independent evidence verification"]
  end
  subgraph PROVIDERS["Configured model providers"]
    OAI["OpenAI"]
    ANT["Anthropic"]
    GEM["Google Gemini"]
    LOCAL["Approved local / other providers"]
  end
  PUB --> PUBAPI --> ID
  BUS --> BUSAPI --> ID
  ID --> POL --> IN --> GATE --> ROUTER
  ROUTER --> OAI
  ROUTER --> ANT
  ROUTER --> GEM
  ROUTER --> LOCAL
  OAI --> OUT
  ANT --> OUT
  GEM --> OUT
  LOCAL --> OUT
  OUT --> LEDGER
  LEDGER --> VERIFY
  OUT --> PUBAPI
  OUT --> BUSAPI
```

This is a target logical architecture, not a claim that every box already exists as a deployed independent service. The first implementation should preserve the existing FastAPI/LTA deployment and introduce clear modules and API contracts before splitting infrastructure into separately operated services.

## 4. Product boundaries

### Truvell Public

Initial experience:
- Governed multi-provider conversations.
- Research and document assistance with source references where available.
- Clear labels for sourced material, model assertions, inference, and uncertainty.
- User-controlled conversation and data settings.
- Accessible explanations of applicable governance decisions without exposing internal secrets or other users' data.

Public product must not expose tenant administration, other users' records, provider secrets, internal policy configuration, or raw audit data belonging to other principals.

### Truvell Business

Initial experience:
- Organization and workspace administration.
- Member roles and scoped access.
- Configurable provider and policy options within supported guardrails.
- Governed AI workspace and approved integrations.
- Audit evidence, verification status, risk events, and export workflows.
- Administrative controls for retention, access review, and incident response where supported.

Business features must be explicitly permissioned. A dashboard display is not evidence that a control operated; operational views must link to underlying records and verification results.

### LTA governance plane

LTA owns:
- Authentication integration and tenant/principal authorization decisions.
- Policy resolution and enforcement.
- Input and output inspection.
- Required pre-execution audit intent persistence.
- Provider dispatch authorization and controlled routing.
- Evidence creation, integrity verification, and governance telemetry.

Product-specific presentation and ordinary workspace workflows stay in the Public or Business application layers. They must not duplicate enforcement logic.

## 5. Truth and evidence model

Every answer or evidence-bearing workflow should preserve distinctions among:

| Label | Meaning |
|---|---|
| Source-backed | A claim is linked to an identifiable source that supports it. |
| Cross-checked | A claim has been checked against one or more independent sources or checks; scope is stated. |
| Model-generated | Content was generated by a model and has not been independently verified. |
| Inference | A reasoned conclusion derived from stated inputs; assumptions are visible. |
| Unverified | Available evidence is insufficient to support a verification claim. |
| Conflicting | Credible sources or checks disagree; disagreement is surfaced rather than hidden. |

Verification metadata should include the claim or artifact being checked, source identifiers, retrieval/check time, method, result, limitations, and verifier identity/version where applicable. A citation's presence alone does not establish that the cited source supports the claim.

## 6. Identity, tenancy, and privacy

- Public accounts and Business organization memberships use distinct authorization scopes even if a common identity provider is adopted later.
- Every data access operation is scoped by authenticated principal and tenant on the server.
- Business organization boundaries are enforced in database queries, cache keys, object storage paths, audit exports, and background jobs.
- Public users cannot enumerate organization tenants or business records.
- Avoid storing raw prompts and completions in audit evidence by default. Prefer content hashes, minimized metadata, policy outcomes, and explicit retention settings. Any content capture must have a documented purpose, access policy, retention period, and customer/user disclosure.
- Define deletion, export, retention, backup, and legal-hold behavior before accepting sensitive production data.
- Provider retention and regional processing remain subject to provider configuration and contracts.

## 7. Provider orchestration

Provider adapters are server-side and selected through an allowlisted routing policy. The router must:
- Validate provider/model availability against tenant policy.
- Apply per-tenant quotas and cost controls.
- Use bounded timeouts, retry rules, and response-size limits.
- Avoid retrying non-idempotent operations unless request semantics permit it.
- Normalize provider errors without leaking secrets or sensitive upstream payloads.
- Pass provider output through output inspection before returning it.
- Record provider/model identifiers and relevant request metadata without logging credentials.

The first release should use existing supported adapters and mock providers for deterministic tests. New providers are added only with contract tests and explicit policy configuration.

## 8. Initial API boundary

Proposed logical API contracts (paths are candidates, not yet implemented):

- Public application: `/public/*`
- Business application: `/business/*`
- Shared governance API: existing LTA gateway routes plus versioned internal interfaces.
- Provider dispatch: internal-only operation; never callable directly by browser clients.
- Evidence verification: authenticated, tenant-scoped verification and export endpoints.

Do not introduce public routes until authentication, authorization, request schemas, rate limits, audit behavior, and route tests are specified.

## 9. Delivery plan

### Milestone 0 — Baseline and architecture (current)
- Revalidate the LTA v2.4.3 source, tests, CI, deployment metadata, and active security findings.
- Record known gaps and confirm the current provider and storage paths.
- Approve this dual-interface architecture and decision record.

### Milestone 1 — Governance contract
- Define stable request, decision, provider-dispatch, audit-intent, response, and error schemas.
- Add architecture tests proving that provider dispatch cannot occur when the pre-execution audit append fails.
- Verify tenant scoping for all evidence and administrative operations.
- Define threat model and data-flow inventory.

### Milestone 2 — Thin vertical slice
- Build a minimal Public UI and Public backend.
- Build a minimal Business UI and Business backend.
- Route both through the same LTA enforcement contract.
- Use mock provider first; then add one live provider behind server-side secrets.
- Demonstrate durable intent, controlled dispatch, output inspection, and verifiable evidence.

### Milestone 3 — Truthfulness evaluation
- Add a reproducible evaluation set for factuality, citation support, uncertainty calibration, contradiction handling, and refusal/abstention behavior.
- Report sample size, model/provider/version, prompt set, scoring rubric, and known limitations.
- Do not claim a universal truth score or guarantee hallucination-free output.

### Milestone 4 — Security and controlled release
- Independent threat review and adversarial testing.
- Tenant isolation and privacy tests.
- Dependency and secret scanning.
- Backup/restore and failure-mode exercises.
- Release only after required checks and review evidence are recorded.

## 10. Release acceptance criteria

A platform release is not ready until:
- Both interfaces use the same governed execution contract.
- Automated tests demonstrate zero provider calls when the required pre-execution audit write fails.
- Cross-tenant access tests pass for application data, audit evidence, exports, caches, and background tasks.
- Provider credentials are absent from client bundles and public responses.
- Output inspection is exercised on actual provider responses.
- Truthfulness labels are backed by traceable evidence and evaluation results.
- Privacy, retention, deletion, and provider data-flow disclosures are documented.
- CI, security checks, and independent review are complete for the exact release commit.
- Documentation distinguishes implemented, tested, staged, and planned capabilities.

## 11. Explicit non-goals for the first prototype

- Training a foundation model.
- Building a new identity provider.
- Claiming complete EU AI Act, GDPR, HIPAA, PCI DSS, or other legal compliance.
- Guaranteeing factual correctness or zero hallucinations.
- Splitting every module into microservices before operational need is demonstrated.
- Launching billing, subscriptions, or enterprise SSO before core authorization and data boundaries are tested.

## 12. Open decisions

1. Which provider is enabled first for the initial live vertical slice?
2. Which authentication approach is selected for Public accounts and Business organizations?
3. What is the minimum user-visible evidence and citation experience for Public?
4. Which Business governance workflows are essential for the first design partner?
5. What retention defaults and deletion semantics are approved for each product?

These decisions must be resolved before production implementation of the affected features.
