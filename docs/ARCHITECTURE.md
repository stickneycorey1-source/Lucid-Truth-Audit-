# Truvell architecture — v2.4.3 (tagged and published as Latest on GitHub; live production deployment verification pending; v2.4.2 last verified production baseline)

## System purpose

Truvell is a FastAPI service providing configurable request-security controls, an LLM gateway path, audit-evidence handling, and tenant-scoped governance records. It is an application-layer control and evidence component; it is not a model, identity provider, legal decision-maker, or conformity-assessment body.

## Active production entry point

The Render service is configured to start the application using:

~~~bash
uvicorn lta.app:app --host 0.0.0.0 --port $PORT
~~~

The deployed environment and backing services are configured outside the repository. Do not infer production topology, storage durability, or provider retention from a local configuration file alone.

## Logical request path

~~~text
Client application
  |
  v
ASGI application / request middleware
  |-- request identifier and response security headers
  |-- bounded request-body handling
  v
API-key authentication and role authorization
  |-- tenant principal
  |-- administrator-only operations
  |-- separate shadow-ingestion credential
  v
Request schema validation
  v
Normalization and configured policy evaluation
  |-- prompt-injection/evasion pattern checks
  |-- configured sensitive-data detection/redaction
  |-- policy decision
  v
Pre-execution durable audit intent gate
  |-- append EXECUTE_PENDING intent record before upstream execution
  |-- fail closed with HTTP 503 / audit.pre_execution_unavailable if append fails
  v
  Configured provider path (guard/chat) OR shadow evaluation
  v
Output-boundary evaluation and configured redaction
  v
Audit record, provenance metadata, metrics, response
~~~

This is a logical overview, not a promise that every endpoint traverses every stage. The shadow endpoint has a distinct path and does not call an upstream model.

Before upstream provider execution, the pre-execution durable audit intent gate appends an `EXECUTE_PENDING` intent record to the audit ledger. If that append fails, the gateway fails closed with HTTP `503` / `audit.pre_execution_unavailable` and does not invoke the upstream provider.

## Major components

- **FastAPI application (lta.app):** route registration, request lifecycle, authentication integration, readiness, and response handling.
- **Configuration (lta.config):** environment-driven settings and tenant configuration.
- **Policy engine (lta.policy_engine):** policy-pack loading, canonicalization, prompt-injection detection, domain rules, and supported redaction.
- **Provider adapters (lta.providers):** upstream model-provider mediation.
- **Audit ledger (lta.audit_ledger):** append-oriented event storage and chain verification.
- **HMAC audit (lta.hmac_audit):** HMAC-backed audit event/checkpoint functionality when configured.
- **Rate limiter (lta.rate_limiter):** tenant rate-limit enforcement and shared backend integration when configured.
- **Shadow intake:** a separate route for shadow event submission; it is not the active request enforcement path.

## Security and trust boundaries

### Authentication boundary

The main API uses configured API-key principals and role checks. Tenant identity is derived from the authenticated credential. A key principal identifier is not a verified human identity, and API-key authentication is not enterprise SSO.

### Policy boundary

Normalization and policy rules are deterministic software checks over configured patterns and metadata. They can reduce known classes of risk but cannot guarantee detection of all prompt injections, evasion techniques, sensitive data, or unsafe model outputs.

### Provider boundary

Provider requests and responses cross into separately operated systems. Their retention, training, regional processing, access controls, and logging are governed by provider configuration and contracts, not solely by LTA.

### Persistence boundary

The application supports configured audit/database backends. The actual production backend, credentials, durability, backup, and restore posture must be verified from the current hosting and database configuration. The Render blueprint is not a complete representation of all production environment settings.

Audit records include structured event metadata and cryptographic integrity material. The shadow-ingestion route is a separate interface and must not be conflated with active request enforcement. Do not infer a zero-retention guarantee across reverse proxies, app logs, providers, tracing, crash reports, backups, or client systems.

## Audit integrity model

Audit entries are linked through SHA-256 entry hashes and previous-entry hashes. HMAC audit functionality supports tenant-scoped events and checkpoints when configured with an appropriate secret and backing store.

Cryptographic integrity is narrower than truth or legal sufficiency. It cannot independently establish that a source is authoritative, the evidence is complete, the event occurred as described, or the legal interpretation is correct. A privileged attacker who can alter both the data and verification environment may exceed the protection offered by a locally operated hash chain.

## Governance data model and user interfaces

The application includes governance and evidence-oriented interfaces. The exact catalogue, system records, assessments, and UI operations should be checked against the deployed release and configuration. A catalogue API or dashboard does not establish that a regulatory catalogue is complete or legally current.

## Agent-discovery surfaces

The application integration tests cover public discovery resources including /llms.txt, /llms-full.txt, /AGENTS.md, sitemap resources, and Markdown representations of selected pages. These surfaces improve discoverability; they are not security controls or certifications.

## Operational responsibilities

Operators remain responsible for:

- TLS, network policy, secrets, key rotation, and access review.
- Provider contracts, data residency, and provider-side retention.
- Application/proxy/observability log configuration.
- Durable backups, restore tests, migrations, and storage monitoring.
- Threat modelling, penetration testing, incident response, and vulnerability management.
- Legal applicability analysis, human oversight, and any required conformity assessment.
