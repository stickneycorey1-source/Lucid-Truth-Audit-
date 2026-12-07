# LTA Framework Digital Twin 4.0 — Architecture and Delivery Plan

**Status:** In active implementation  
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

Build a dedicated **simulation runtime** that reuses the production LTA policy and validation components where practical, but constructs its own in-memory or temporary stores and mock-only dependencies for each run. The runtime must not call the production application lifespan or instantiate the production gateway runtime.

### Current implementation slice

The Python runtime in `lta/simulator_runtime.py` copies only four explicitly allowlisted policy-pack files from the repository into a fresh temporary directory: `general_enterprise`, `finance_pci`, `healthcare_hipaa`, and `logistics_fmcsa`. It then instantiates the production `PolicyEngine` against that temporary directory. Missing policy files or failed policy loads stop runtime initialization; the simulator does not silently substitute an empty pack for a requested production policy.

Each runtime instance creates its own in-memory SQLite `AuditLedger`. The exact source bytes of each copied policy pack are SHA-256 fingerprinted, and the digest is included in the result and ephemeral audit metadata for replay/drift comparison. It does not load production `Settings`, environment secrets, provider adapters, production database paths, or the FastAPI lifespan. It makes no upstream provider calls.

The current source-reused control paths are:

- **Input guard:** evaluates synthetic input with the selected production policy pack, including prompt-injection detection and sensitive-data redaction.
- **Output guard:** evaluates synthetic model output with the production output-policy path. API-secret leakage is blocked, and policy-configured or caller-tightened PII types can be blocked. A caller cannot weaken restrictions already present in a policy pack.

For both policy paths, the temporary ledger stores a SHA-256 digest of the tested text plus synthetic decision metadata—not the raw input or output. Blocked text is never returned as sanitized content. Each result includes the policy version and source-file digest, source-reuse fidelity, audit-chain verification, and `production_evidence: false`.

The runtime also exercises synthetic identity checks with the production `Settings.authenticate` hashed-key lookup and a shared `role_allows` predicate used by the production FastAPI admin dependency. It constructs only two test-only principals (client and admin) directly in memory; it does not call `Settings.from_env`. Missing and invalid credentials return simulated 401 outcomes, and a client attempting an admin-only action receives a simulated 403. Audit records contain only the credential SHA-256 digest and synthetic principal/decision metadata, never the token.

Rate-limit scenarios use the production `SlidingWindowRateLimiter` with a deterministic injected clock and per-run in-memory buckets. They cover threshold rejection, retry-after calculation, and expiry at the sliding-window boundary. The simulator does not configure Redis or make network calls.

This is still a narrow execution slice. It is not an end-to-end simulation of authentication, the FastAPI request lifecycle, provider routing, rate limiting, shadow ingestion, HMAC, or governance. The runtime tests must pass in CI before this slice is promoted from source-reviewed to tested in the capability inventory.

## 5. Evidence model

Each run should produce a manifest with:

- Run ID, timestamp from a deterministic test clock, scenario ID, and seed.
- LTA source commit, policy-pack digest/version, simulator version, and test-suite version.
- Control IDs exercised and expected outcomes.
- Observed decisions, redaction categories, status codes, and latency measurements.
- Audit-chain verification result and provenance digest.
- Isolation assertions (no network, no production DB, no secrets, no persistent writes).
- Explicit `synthetic: true`, `production_evidence: false`, and `unsigned: true` labels.

A report must separate **control behavior** from **evidence quality**. For example, a prompt-injection block may pass its behavior test while the run remains non-production evidence.

## 6. Threat model and abuse cases

- Prompt injection in user text, retrieved content, provider output, policy descriptions, and scenario metadata.
- Cross-tenant access attempts and identifier substitution.
- Secret leakage through errors, logs, metrics labels, traces, exports, and browser state.
- Tampering with audit records, provenance JSON, checkpoints, and exported reports.
- Resource exhaustion through oversized prompts, huge scenario batches, pathological regex input, and concurrency.
- SSRF or accidental provider calls through test fixtures and user-controlled URLs.
- Confused-deputy paths where the Lab inherits production credentials or permissions.
- Misleading governance evidence where a simulated pass is represented as production assurance.

The Lab must treat all prompts, fixture text, imported artifacts, and provider outputs as untrusted data. Scenario definitions are validated against a strict schema; natural-language instructions inside a fixture never alter the simulator's control flow.

## 7. UI modules

1. **Framework inventory** — implementation state, source files, tests, route mapping, and drift warnings.
2. **Identity & Access** — synthetic principals, tenant boundaries, roles, auth outcomes.
3. **Threat Lab** — normalization, injection variants, redaction and false-positive cases.
4. **Policy Workbench** — pack selection, version pinning, rule-by-rule decisions.
5. **Gateway Pipeline** — request stages, mock provider, output checks, fault injection.
6. **Resilience** — rate-limit windows, bursts, timeouts, degraded dependencies.
7. **Shadow Mode** — digest-only ingestion and persistence boundaries.
8. **Evidence Integrity** — hash chain, provenance binding, HMAC events/checkpoints, tamper tests.
9. **Governance** — system inventory, versions, catalogue, applicability, evidence mapping.
10. **Observability** — metrics, event timeline, latency and decision breakdown.
11. **Business Simulation** — existing six-model financial engine.
12. **Reports & Exports** — reproducible manifest, control matrix, synthetic JSON/HTML report.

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

### Phase B — input and output policy runtime

The current runtime provides two source-reused policy paths backed by the actual repository policy packs and the production `PolicyEngine`:

- Input scenarios cover allow, direct prompt-injection block, and redaction using the selected policy pack.
- Output scenarios cover benign output, API-secret leakage blocking, and policy-configured or caller-tightened PII blocking.
- Only the four named policy packs are copied into a per-run temporary directory. An unknown or missing pack fails closed.
- A per-run in-memory SQLite ledger stores content digests and synthetic decision metadata; raw test text is not persisted.
- Every result is explicitly marked synthetic and not production evidence, and includes an audit-chain verification result.
- Tests assert that blocked content is not returned, raw test text is absent from audit export, invalid policy/PII inputs fail, and the runtime makes no network connections.

This remains a narrow runtime slice. Authentication/RBAC, tenant isolation, full FastAPI request validation, rate limiting, provider fault simulation, shadow mode, HMAC/checkpoints, governance lifecycle, and metrics scenarios remain future work. No production settings, credentials, customer data, or provider calls are used.

### Next implementation sequence

1. Verify the runtime tests and all required CI workflows on the current branch head.
2. Add tenant-isolation, request-contract, and streaming body-limit scenarios.
3. Add provider contract mocks, full gateway sequencing, shadow-mode behavior, and fault injection.
4. Add audit tamper, provenance, HMAC, and checkpoint scenarios using only per-run ephemeral keys and stores.
5. Add deterministic manifests, control-level reports, and governance lifecycle simulation.
6. Add drift checks so new production routes and controls cannot silently remain unmapped.
