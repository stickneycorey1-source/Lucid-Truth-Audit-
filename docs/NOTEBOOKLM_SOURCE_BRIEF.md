# Truvell — NotebookLM Source Brief

**Document purpose:** provide a grounded, source-led briefing for NotebookLM research, product explanation, proof-of-concept preparation, and evidence review.

**Canonical product:** Truvell (internal project name: Lucid-Truth-Audit / LTA)  
**Primary website:** https://truvell.live/  
**API host:** https://api.truvell.live/  
**Repository:** https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/

## 1. Product in plain language

Truvell is an application-layer security and governance gateway for selected traffic from applications that use large language models. It provides authenticated API routes, request validation and normalization, configured policy evaluation, sensitive-data handling, audit metadata, cryptographic chain verification, and tenant-scoped AI governance records.

The product's positioning is **“Evidence before assurance.”** It is intended to help technical and governance teams make controls and evidence more inspectable. It is not a model, identity provider, legal decision-maker, conformity-assessment body, or guarantee that model outputs are true or safe.

## 2. Main components

- **Guard API:** evaluates one submitted input through the configured guard pipeline.
- **Chat-completions gateway:** provides a compatible route through configured provider and policy handling.
- **Shadow ingestion:** evaluates a submitted prompt and records a digest and associated metadata; inspect the response's persistence status rather than assuming HTTP 202 proves a completed write.
- **Audit ledger:** stores structured records linked by SHA-256 hashes. Version-2 records bind the digest of canonical provenance JSON into the entry hash.
- **Optional HMAC audit:** supports tenant-scoped audit events and checkpoints when correctly configured.
- **Governance register:** supports tenant-scoped AI-system inventory, system versions, shared requirement-catalogue references, and append-only applicability assessments.
- **Operational endpoints:** health, readiness, and Prometheus metrics.

## 3. Security and trust boundaries

1. API-key principals and roles control access. A credential principal is not proof of a natural person's identity and is not enterprise SSO.
2. Normalization and policy checks are deterministic software controls over configured patterns and metadata. They cannot guarantee detection of every attack or unsafe output.
3. Provider requests cross into separately operated systems. Provider retention, training, regional processing, and logging depend on provider configuration and contract.
4. The audit/governance storage backend and deployment configuration must be checked at the exact deployed commit. Do not assume a preview storage backend is active in production.
5. A hash chain or HMAC supports integrity checks under a defined threat model. It does not prove truth, source authority, completeness, legal currency, or correct interpretation.
6. A digest is not anonymization. Raw content may still be handled by proxies, application logs, tracing, providers, crash reporting, backups, or client systems unless those layers are separately configured and tested.

## 4. Live deployment evidence snapshot

The Render control-plane metadata inspection observed the production service configured on branch `main`, automatic deployment on commit, one instance, and the Free plan. The latest deployment returned by Render was marked **live** for commit:

`61003bffdb7d6a8460d5c702ba50f45fe52dfda5`

Deployment commit message: `fix(audit): normalize latency_ms to 6 decimals and tolerate 1-ULP Hrana float drift`.

This is deployment metadata, not proof that all routes, storage paths, audit chains, backups, or security controls were independently tested at that commit. Keep this distinction explicit.

## 5. Agent-readability scan snapshot

An Agent Readiness scan of https://api.truvell.live completed with:
- Vercel Agent Readability score: **98/100 (Excellent)**
- llms.txt score: **100/100**
- Accessibility score: **100/100**
- 1 page scanned
- 66 checks passed and 1 failed

The single failed site-level check was discovery of a root OpenAPI specification at a well-known location. The public OpenAPI endpoint is intentionally disabled by design; the maintained Markdown API reference is the supported public contract. Do not expose an interactive schema endpoint solely to improve a crawler score without a separate security review.

The scanner also reported a canonical URL with a duplicate trailing slash. Treat this as a website metadata cleanup item, not an API security defect.

Scan report: https://agent-ready.dev/scan/8IlI2PIGpV

## 6. Proof-of-concept workflow

Use the separate [Proof of Concept guide](PROOF_OF_CONCEPT.md) for the reproducible sequence:
1. Record the environment, commit, and version.
2. Check liveness and readiness.
3. Send a benign synthetic request to the guard API.
4. Send a harmless synthetic prompt-injection test.
5. Optionally exercise shadow ingestion with its separate credential.
6. Verify the audit chain with an administrator credential.
7. Capture exact responses, timestamps, request IDs, policy metadata, and any failure/degraded persistence status.

Use an isolated staging environment, synthetic data, and a mock provider where possible. Never upload secrets or real personal/customer data to NotebookLM.

## 7. Current limitations that must remain visible

- The deployment metadata shows one Render instance; it is not a high-availability deployment.
- Two-instance concurrent writes and complete chain verification remain separate release gates unless newer evidence closes them.
- Controlled storage outage/recovery, formal restart/redeploy append/read verification, and backup restoration must be independently demonstrated.
- Production Turso activation must be verified from effective runtime configuration; preview checks do not prove production activation.
- No reproducible latency/throughput benchmark is established by test counts or a small concurrency check.
- Public OpenAPI discovery is intentionally disabled; use the maintained Markdown API reference.
- The current website/docs evidence snapshot contains historical records. Always cite the evidence date and exact commit, and refresh claims before external publication.

## 8. NotebookLM source collection

Recommended sources to add alongside this brief:
1. `README.md` — quickstart and product summary; review claims against newer deployment evidence.
2. `docs/API_REFERENCE.md` — routes, roles, and operational behavior.
3. `docs/ARCHITECTURE.md` — trust boundaries, storage, audit model, and responsibilities.
4. `docs/OVERVIEW.md` — intended users and product components.
5. `docs/PROOF_OF_CONCEPT.md` — demonstration procedure and acceptance record.
6. `docs/VALIDATION_AND_BENCHMARKS.md` — dated CI, preview, production, and performance evidence; note its evidence date.
7. `docs/TURSO_REMOTE_STORAGE_VALIDATION.md` — preview evidence and production activation limits.
8. `SECURITY.md` — security policy; compare its claims with architecture and validation evidence before quoting.
9. `PRICING.md` — commercial planning terms; distinguish proposed pricing from an available offer.
10. This brief — consolidated source map and claim boundaries.

## 9. Questions NotebookLM should answer from cited sources

- What does Truvell do, and where does it sit in an LLM application architecture?
- Which routes require tenant, shadow, or administrator credentials?
- What does a valid SHA-256 chain establish, and what does it not establish?
- Which storage and deployment facts are verified for production versus preview?
- What evidence is still required before multi-instance or high-availability claims?
- What does the proof-of-concept demonstrate, and what remains outside its scope?
- Which statements in marketing or security copy are stronger than the available evidence?
- Which claims require legal review before being described as EU AI Act alignment or compliance?

## 10. Source and claim discipline

For every factual answer:
- Cite the source document and its evidence date.
- Distinguish source-code capability, automated test result, preview observation, production observation, and commercial proposal.
- Do not combine results from different commits or environments as if they were one test.
- If sources conflict, report the conflict and identify the controlling artifact; do not silently choose the more favorable claim.
- Do not turn “aligned,” “supports,” “designed to,” or “tested in preview” into “compliant,” “certified,” “zero retention,” or “production proven.”
- Treat NotebookLM summaries as secondary explanations. The source documents and exact deployed commit remain authoritative.
