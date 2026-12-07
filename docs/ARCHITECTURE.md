# LTA System Architecture — v2.4.0

## System purpose

Lucid-Truth-Audit is a FastAPI service that provides configurable request security controls, an LLM gateway path, audit evidence handling, and tenant-scoped governance records. It is an application-layer control and evidence component; it is not a model, identity provider, legal decision-maker, or conformity-assessment body.

## Logical request path

```text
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
Configured provider path (guard/chat) OR shadow evaluation
  v
Output-boundary evaluation and configured redaction
  v
Audit record, provenance metadata, metrics, response
```

This is a logical overview, not a promise that every endpoint traverses every stage. The shadow endpoint has a distinct path and does not call an upstream model.

## Security and trust boundaries

### Authentication boundary
The main API uses configured API-key principals and role checks. Tenant identity is derived from the authenticated credential. A key principal identifier is not a verified human identity, and API-key authentication is not enterprise SSO.

### Policy boundary
Normalization and policy rules are deterministic software checks over configured patterns and metadata. They can reduce known classes of risk but cannot guarantee detection of all prompt injections, evasion techniques, sensitive data, or unsafe model outputs.

### Provider boundary
Provider requests and responses cross into separately operated systems. Their retention, training, regional processing, access controls, and logging are governed by provider configuration and contracts, not solely by LTA.

### Persistence boundary
The audit ledger and governance store use SQLite in the current implementation. The audit ledger explicitly rejects PostgreSQL connection URLs. Persistent deployments therefore require a durable mounted volume, backup and restore controls, file permissions, and migration testing.

The audit ledger records structured metadata and cryptographic digests. The shadow-ingestion route computes a digest of the submitted prompt and passes the digest—not raw prompt text—to the ledger. This does not establish zero retention across reverse proxies, app logs, providers, tracing, crash reports, backups, or client systems.

## Audit integrity model

Audit entries are linked through SHA-256 entry hashes and previous-entry hashes. Version-2 entries also bind the SHA-256 digest of the exact canonical provenance JSON into the entry-hash material. Verification checks the stored provenance digest and recomputes the entry hash.

An optional HMAC audit log supports tenant-scoped events and checkpoints when configured with a sufficiently long secret. HMAC key protection and independent checkpoint retention are operational responsibilities.

Cryptographic integrity is narrower than truth or legal sufficiency. It cannot independently establish that a source is authoritative, the evidence is complete, the event occurred as described, or the legal interpretation is correct. A privileged attacker who can alter the database and the verification environment may exceed the protection offered by a local hash chain.

## Governance data model

- **AI systems:** tenant-owned records describing an AI system.
- **System versions:** versioned snapshots associated with a tenant-owned system.
- **Catalogue releases:** versioned collections of shared requirement records.
- **Requirements:** immutable reference records within a catalogue release.
- **Assessments:** tenant-scoped applicability records linked to a system, system version, and requirement release.
- **Supersession:** a new assessment can supersede a previous assessment with a recorded reason; assessment history is append-only.

The current browser console is read-only. Authorized administrators can create/update governance records through the API. Catalogue contents must be sourced, version-pinned, and reviewed; the presence of a catalogue API does not establish completeness or legal currency.

## Rate-limiting scope

The current `SlidingWindowRateLimiter` uses process-local memory protected by a thread lock. Passing a Redis URL does not activate Redis storage; the implementation emits a warning and continues locally. Counters reset on process restart and are not shared across instances. This is not a distributed rate-limiting control. Deployments that require coordinated limits across workers or instances need a shared backend implementation and integration tests.

## Deployment posture

The repository's Render blueprint describes a Docker web service, a persistent disk at `/var/data`, health check at `/healthz`, SQLite audit/intake paths, a mock provider default, and secret environment variables. A blueprint is desired configuration, not proof of the live service's runtime, plan, disk attachment, or environment. Compare the Render service's actual settings and mounted storage with `render.yaml` before relying on persistence or reproducing a deployment. Review [render.yaml](../render.yaml) and [SECURITY.md](../SECURITY.md) before deploying elsewhere.

Production interactive API documentation is disabled by default. The supported public checks are [health](https://lucid-truth-audit.onrender.com/healthz) and [readiness](https://lucid-truth-audit.onrender.com/readyz).

## Operational responsibilities

Operators remain responsible for:
- TLS, network policy, secrets, key rotation, and access review.
- Provider contracts, data residency, and provider-side retention.
- Application/proxy/observability log configuration.
- Durable backups, restore tests, migrations, and disk monitoring.
- Threat modelling, penetration testing, incident response, and vulnerability management.
- Legal applicability analysis, human oversight, and any required conformity assessment.
