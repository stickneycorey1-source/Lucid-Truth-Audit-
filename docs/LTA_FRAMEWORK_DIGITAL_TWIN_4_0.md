# LTA Framework Digital Twin 4.0 — Architecture and Delivery Plan

**Status:** Proposed  
**Target branch:** `feature/lta-framework-digital-twin-4.0`  
**Scope:** Expand the existing Business Simulation Lab into a synthetic, isolated model of the LTA control plane and evidence lifecycle.

## 1. Objective

The Lab should let an operator model how LTA behaves across its documented security, gateway, audit, governance, and operational components—not only the economics of a hypothetical AI business.

The Lab is a **digital twin / control-validation environment**, not a second production instance and not a substitute for integration, penetration, or conformity testing. It should expose which behavior is faithfully reused from LTA source code, which behavior is a deterministic simulation, and which behavior remains outside the Lab's capabilities.

The existing six business models and financial analysis remain available as one module. They become one workload profile in a broader LTA simulation workspace.

## 1A. Verified as-built baseline

The source tree at the starting commit (`e783c442fa550bbf60890c73e067bf5ce2a3d7a8`) currently implements these runtime route families:

- Public/runtime: `GET /healthz`, `GET /readyz`, `GET /version`.
- Policy and gateway: `GET /v1/policies`, `POST /api/v1/guard`, `POST /v1/chat/completions`.
- Shadow: `POST /v1/shadow/ingest`.
- Audit: `GET /v1/audit/verify`, `GET /v1/audit/export`, `GET /v1/audit/events`, `POST /v1/audit/checkpoint`, `POST /v1/audit/checkpoint/verify`.
- Metrics: `GET /metrics`.
- Commercial intake: `POST /v1/inquiries`, `GET /v1/admin/inquiries`.
- Static UI: `/`, `/dashboard`, `/simulator` and their JavaScript assets.

The source inspection did **not** find the documented `/api/v1/governance/*` route family or a corresponding governance-register implementation in the current application tree. The README/API reference/overview language describing an implemented AI-system inventory, requirements catalogue, applicability-assessment API, and governance console is therefore ahead of the verified runtime implementation and must not be represented as live capability. Treat the governance register and EU AI Act workbench in this proposal as **planned**, until implementation and live route tests prove otherwise.

Likewise, this digital twin must distinguish three states in its inventory: `implemented_and_tested`, `documented_or_planned`, and `not_present`. A documentation claim is not proof of an implemented route or control. The capability inventory must be derived from source inspection and tests, not copied from product prose.

## 2. Non-negotiable trust boundaries

1. **Synthetic-only by default.** All principals, tenants, prompts, personal-data tokens, provider responses, governance records, and evidence artifacts are generated fixtures.
2. **No production credentials.** Never load or request `LTA_API_KEY`, tenant secrets, provider API keys, HMAC secrets, or deployment credentials in the Lab.
3. **No production data plane.** No access to production tenant records, provider endpoints, production SQLite files, Render disks, or live audit records.
4. **No external provider calls.** Provider behavior is represented by deterministic mock adapters and simulated faults.
5. **No production ledger writes.** Simulation events stay in an isolated, per-run ephemeral store or in browser-local state. They are not appended to the production SHA-256 ledger or HMAC log.
6. **Explicit evidence labeling.** Every generated artifact is marked synthetic, unsigned unless explicitly signed by a test-only ephemeral key, and `production_evidence: false`.
7. **Fail closed in the simulator.** Invalid scenario definitions, unknown control IDs, malformed metadata, unsupported transitions, and exceeded resource limits produce explicit errors—not implicit allow decisions.
8. **Separate simulation from assurance.** A green simulation result means only that the selected test scenario behaved as expected under the stated model and version. It is not a security certification, legal conclusion, audit opinion, or EU AI Act conformity assessment.

## 3. Capability coverage map

The Lab should provide one module per production capability and show the source/version and fidelity level behind each result.

| LTA capability | Digital-twin module | Required scenario coverage |
|---|---|---|
| Tenant API-key authentication | Identity & access simulator | valid/invalid/missing credentials, hashed-key lookup, tenant identity derivation |
| Role authorization | RBAC simulator | tenant/client/admin route matrix, forbidden admin actions, least privilege |
| Tenant isolation | Multi-tenant simulator | cross-tenant reads/writes, IDOR-style ownership checks, namespace separation |
| Request validation | API contract simulator | missing fields, extra fields, bounds, oversized bodies, malformed metadata, invalid types |
| Normalization | Input canonicalization simulator | NFKC, zero-width/BiDi removal, homoglyph and encoded variants |
| Prompt-injection detection | Threat simulation | direct/obfuscated instruction override, data exfiltration requests, policy evasion, false-positive controls |
| PII/secret redaction | Data protection simulator | synthetic email/phone/SSN/PAN/API-key/MRN/CDL/account tokens; redaction counts and output checks |
| Policy packs | Policy workbench | general enterprise, finance/PCI, healthcare/HIPAA, logistics/FMCSA; version pinning and rule-by-rule decisions |
| Guard endpoint | Request pipeline | allow, allow-redacted, block, validation reject, rate limit, audit-degraded cases |
| Chat-completions gateway | Gateway pipeline | request/response stages, provider selection, timeout/error behavior, output checks, sanitized error paths |
| Provider adapters | Provider simulator | mock/OpenAI/Anthropic/Gemini adapter contracts, timeout, malformed response, upstream rejection; never make network calls |
| Rate limiting | Abuse and resilience | per-tenant windows, burst traffic, auth-failure throttling, boundary and reset cases |
| Shadow ingestion | Shadow-mode simulator | raw prompt remains out of generated audit record; digest metadata, acceptance vs persistence status |
| SHA-256 audit ledger | Evidence integrity lab | append, chain verification, tampered payload, broken previous hash, provenance digest mismatch, legacy/new hash versions |
| HMAC audit/checkpoints | Checkpoint lab | event sequence, tenant scoping, valid/invalid key, altered checkpoint, cross-tenant verification rejection |
| Provenance | Provenance inspector | policy/config fingerprints, canonical provenance bytes, hash binding, source metadata completeness |
| AI-system inventory | Governance register | create/read/update/version, tenant ownership, optimistic concurrency conflicts |
| Requirements catalogue | Requirement catalogue | source URI, legal instrument, jurisdiction, version/release, effective dates, immutable catalogue records |
| Applicability assessments | Assessment workbench | applicability rationale, evidence references, owner, review state, supersession, missing-evidence warnings |
| Metrics/observability | Operations dashboard | request counts, allow/block/redact/reject rates, latency distributions, provider errors, audit failures |
| Health/readiness/deployment | Operations simulator | live vs ready distinction, database/policy unavailable, degraded dependencies, config drift |
| Business Simulation Lab | Workload/economics module | retain six models, four scenarios, deterministic projections, Monte Carlo and sensitivity |

The capability map is a target inventory, not a claim that all modules are already implemented.

## 4. Runtime architecture

### Preferred execution model

Build a dedicated **simulation runtime** that reuses the production LTA policy and validation components where practical, but constructs its own in-memory or temporary stores and mock-only dependencies for each run. The runtime must not call the production application lifespan or inherit production settings.

The browser UI is a presentation and scenario-authoring layer. The Python simulation runtime is the source of truth for components that need implementation fidelity. Existing browser-only financial calculations can remain client-side.

Before implementing this runtime, verify that each reused component can be instantiated with explicit dependencies and that no module-level initialization opens production files, reads secrets, or makes network calls. If a component cannot be safely reused, isolate a small adapter and mark its fidelity as simulated rather than duplicating its behavior silently.

### Logical flow

```mermaid
flowchart TD
  UI[Lab UI and scenario builder] --> VAL[Scenario schema and resource limits]
  VAL --> ORCH[Isolated simulation orchestrator]
  ORCH --> ID[Auth and RBAC fixtures]
  ORCH --> PIPE[Request validation and policy engine]
  PIPE --> RED[Normalization and redaction]
  RED --> MOCK[Mock provider and fault injector]
  MOCK --> OUT[Output policy checks]
  ORCH --> RATE[Ephemeral rate limiter]
  ORCH --> AUD[Temporary SHA-256 ledger]
  ORCH --> HMAC[Ephemeral HMAC checkpoints]
  ORCH --> GOV[Temporary governance register]
  ORCH --> MET[Simulation metrics]
  ID --> REPORT[Scenario timeline and findings]
  PIPE --> REPORT
  RED --> REPORT
  MOCK --> REPORT
  OUT --> REPORT
  RATE --> REPORT
  AUD --> REPORT
  HMAC --> REPORT
  GOV --> REPORT
  MET --> REPORT
  REPORT --> UI
```

The orchestrator must use a fixed allowlist of simulation operations. It must not expose arbitrary Python execution, arbitrary URL fetches, arbitrary filesystem paths, arbitrary policy loading, or user-supplied code.

## 5. Scenario and evidence model

Every scenario should have:
- `scenario_id`, schema version, title, description, and deterministic seed.
- LTA source version / commit and capability version under test.
- Synthetic tenant and principal fixtures with declared roles.
- Synthetic request and response fixtures.
- Explicit expected decision and expected evidence behavior.
- Fault-injection settings selected from a fixed enum.
- Execution limits (maximum events, requests, payload bytes, iterations, and duration).
- A list of control IDs exercised and controls not exercised.
- A reproducible run manifest and event timeline.

Every result should report:
- Expected vs observed outcome.
- Pass/fail/inconclusive/not-tested status per control.
- Evidence artifacts and integrity checks.
- Latency and resource counters where measured.
- Failure stage and safe error code.
- Fidelity label: `source_reused`, `contract_simulated`, or `illustrative_only`.
- Limitations and excluded paths.

Avoid a single opaque "LTA score". Use a control coverage matrix and explain the denominator. A control that was not exercised is not a pass.

## 6. EU AI Act and governance workbench

Add a governance module that models the LTA system inventory, version history, requirement catalogue, applicability assessments, evidence references, review ownership, and supersession lifecycle.

Regulatory mappings must be versioned and traceable to an authoritative source, with jurisdiction, instrument, article/paragraph, source URI, publication/effective dates, retrieval date, and reviewer. Applicability must be represented as `not_assessed`, `potentially_applicable`, `applicable`, `not_applicable_with_rationale`, or `requires_legal_review`. The Lab must not auto-declare compliance.

For EU AI Act work, separate technical control evidence from organizational obligations and legal determinations. Human oversight, risk classification, provider/deployer role, intended purpose, prohibited practices, high-risk qualification, fundamental-rights impact assessment, conformity assessment, registration, transparency, and post-market/incident obligations require their own evidence and accountable review. The catalogue must not be treated as legally complete until each mapping is sourced and reviewed against the applicable consolidated law and amendments.

## 7. UX structure

Keep the existing business economics module, but organize the Lab as a workspace with these modules:

1. **Overview** — run summary, capability coverage, latest scenario, unresolved findings.
2. **Identity & Access** — tenant/principal fixtures, role matrix, auth abuse.
3. **Request Pipeline** — validation, normalization, policy decisions, redaction.
4. **Threat Lab** — prompt injection, encoded/evasive inputs, false-positive tests.
5. **Provider & Gateway** — adapter behavior, output inspection, timeout/failure modes.
6. **Resilience** — rate limiting, burst load, dependency failures, readiness degradation.
7. **Evidence Integrity** — hash chain, provenance binding, HMAC events/checkpoints, tamper tests.
8. **Governance** — system inventory, versions, catalogue, applicability, evidence mapping.
9. **Observability** — metrics, event timeline, latency and decision breakdown.
10. **Business Simulation** — existing six-model financial engine.
11. **Reports & Exports** — reproducible manifest, control matrix, synthetic JSON/HTML report.

The interface should show a persistent isolation banner and a clear source-fidelity label for each module.

## 8. Test strategy and release gates

### Unit tests
- Scenario schema validation, bounds, deterministic seeds, canonical serialization.
- Fixture isolation and proof that no production settings/secrets are loaded.
- Each module's state transitions and negative paths.
- Stable replay for the same source version, scenario, and seed.

### Integration tests
- Complete request path from synthetic auth through policy, redaction, mock provider, output checks, and temporary audit.
- Tenant isolation across all simulated data stores.
- Audit chain and provenance verification after append and after tamper injection.
- HMAC checkpoint creation/verification and negative cases.
- Governance lifecycle and assessment supersession.

### Security tests
- Assert no network egress from simulation execution.
- Assert no production DB path, secret, provider, or persistent ledger is reachable.
- Resource-exhaustion limits and malformed scenario rejection.
- Prompt injection is treated as untrusted test input, never as scenario instructions.
- Cross-tenant access attempts fail closed.
- Exported artifacts contain no real secrets and are clearly marked synthetic/unsigned.

### CI and deployment gates
- Existing Python test suite and existing Node simulator suite remain green.
- New isolated runtime unit/integration/security suites pass.
- CodeQL and dependency/security workflows pass.
- Browser smoke test covers every module and verifies no console errors.
- Production deployment is not considered validated merely because CI or a merge succeeds.

## 9. Phased delivery

### Phase A — inventory and safety contract
- Freeze the capability inventory against source code and API reference.
- Add architecture, data-flow, threat model, and explicit non-goals.
- Add automated isolation tests before adding execution features.

### Phase B — isolated simulation runtime
- Create per-run synthetic context, ephemeral storage, mock provider registry, deterministic clock/seed, and fixed scenario schema.
- Reuse policy, normalization, validation, rate-limit, and ledger components only after isolation review.
- Add complete guard-pipeline scenario runner.

### Phase C — control modules
- Add identity/RBAC, tenant isolation, policy/redaction, provider/gateway, rate-limit, shadow-mode, audit/provenance/HMAC, and operational-failure modules.

### Phase D — governance and regulatory traceability
- Add AI-system lifecycle, requirement releases, applicability assessments, evidence mapping, review workflow, and sourced EU AI Act references.

### Phase E — unified reporting and UX
- Add workspace navigation, timeline, control coverage matrix, expected/observed comparisons, export manifests, and retain the financial module.

### Phase F — hardening and production verification
- Run CI, security review, browser smoke tests, isolation checks, and live production verification after separately approved merge/deploy.

## 10. Acceptance criteria

The Lab is not "full LTA coverage" until:
- Every production route and major control family is mapped to a Lab module or explicitly marked out of scope.
- Every control has positive, negative, boundary, and degraded-mode test cases where applicable.
- Source-reused behavior is version-pinned and drift-detected against production code.
- All runs are deterministic and reproducible from their manifest.
- Every module passes isolation tests and has no production-data or credential path.
- Every result distinguishes tested, failed, inconclusive, and not tested.
- The evidence chain, provenance binding, HMAC, and governance lifecycle are exercised end to end.
- The existing six-model Business Simulation functionality remains intact.
- Documentation states that the Lab is a testing aid and not a conformity assessment or certification.

## 11. Implementation progress

### Phase B — first isolated runtime slice

The branch now contains an initial Python simulation runtime in `lta/simulator_runtime.py`. It reuses the production `PolicyEngine` for guard decisions and the production `AuditLedger` with a per-run in-memory SQLite database. The policy engine receives a fresh empty temporary directory, so repository policy files and operator-supplied policy paths are not loaded.

The first scenario is intentionally narrow:
- Synthetic-only, bounded guard requests with a fixed policy allowlist.
- Direct reuse of LTA input policy evaluation, including injection blocking and redaction behavior.
- Mock provider identity only; no provider adapter is invoked.
- Only prompt SHA-256, decision metadata, and synthetic markers are written to the ephemeral ledger; raw prompt content is not persisted.
- Audit-chain verification is returned with each run.
- Explicit `source_reused` fidelity and `production_evidence: false` labels.

This is a first vertical slice, not full framework coverage. Authentication/RBAC, tenant isolation, the complete FastAPI request path, output inspection, rate limiting, shadow mode, HMAC, provider fault simulation, governance lifecycle, and metrics scenarios remain future work. The runtime does not load production settings or credentials and must not be interpreted as a production integration test.

### Next implementation sequence

1. Run the new Python isolation and behavior tests in CI; promote the capability status only after they pass.
2. Add the full request-contract, authentication/RBAC, tenant-isolation and rate-limit scenarios.
3. Add provider contract mocks, output checks, shadow-mode behavior, and fault injection.
4. Add audit tamper, provenance, HMAC and checkpoint scenarios using only per-run ephemeral keys and stores.
5. Add deterministic manifests, control-level reports, and governance lifecycle simulation.
6. Add drift checks so new production routes and controls cannot silently remain unmapped.
