# LTA System Architecture — application version 2.4.1

## System purpose

Lucid-Truth-Audit is a FastAPI service that provides configurable request security controls, an LLM gateway path, audit evidence handling, and tenant-scoped governance records. It is an application-layer control and evidence component; it is not a model, identity provider, legal decision-maker, or conformity-assessment body.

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
Configured provider path (guard/chat) OR shadow evaluation
  v
Output-boundary evaluation and configured redaction
  v
Audit record, provenance metadata, metrics, response
~~~

This is a logical overview, not a promise that every endpoint traverses every stage. Shadow ingestion has a distinct path and does not call an upstream model.

## Security and trust boundaries

### Authentication boundary

The main API uses configured API-key principals and role checks. Tenant identity is derived from the authenticated credential. A key principal identifier is not a verified human identity, and API-key authentication is not enterprise SSO. Tenant/shadow API-key digests use a dedicated persistent pepper; the pepper is distinct from API keys and audit-HMAC keys.

### Policy boundary

Normalization and policy rules are deterministic software checks over configured patterns and metadata. They can reduce known classes of risk but cannot guarantee detection of all prompt injections, evasion techniques, sensitive data, or unsafe model outputs.

### Provider boundary

Provider requests and responses cross into separately operated systems. Their retention, training, regional processing, access controls, and logging are governed by provider configuration and contracts, not solely by LTA.

### Rate-limiting boundary

The sliding-window limiter supports either process-local counters or a Redis-backed shared implementation. When Redis is configured, a Lua operation performs pruning, counting, decision, insertion, and expiry atomically using Redis server time. A Redis failure raises an unavailable condition and requests fail closed; the implementation must not silently downgrade to local counters. Without Redis, counters are process-local, reset on restart, and are not shared across instances.

### Persistence boundary

The primary audit ledger and optional HMAC audit log are separate stores. The implementation supports local SQLite and a remote Turso/libSQL integration path. Remote primary and HMAC databases must use distinct URLs and database-scoped tokens because they have separate schemas and roles.

The live Render service metadata observed on 2026-12-10 reported Python runtime, Free plan, and one instance. The repository render.yaml describes a Docker service, Starter plan, and persistent disk. This is a configuration mismatch; the blueprint is not evidence that the live service has that disk or plan. Verify the actual mount, effective variables, and backend before relying on persistence or recovery claims.

### Retention boundary

The shadow-ingestion route computes a digest of the submitted prompt and passes the digest—not raw prompt text—to the audit ledger. This does not establish zero retention across reverse proxies, application logs, providers, tracing, crash reports, backups, or client systems. A digest can remain linkable and is not anonymization.

## Audit integrity model

Primary audit entries are linked through SHA-256 entry hashes and previous-entry hashes. Version-2 entries also bind the SHA-256 digest of the exact canonical provenance JSON into the entry-hash material. Verification checks the stored provenance digest and recomputes the entry hash. The legacy calculation remains available for older entries that do not carry the version-2 binding.

The optional HMAC event log uses a minimum 32-byte active key. New events and checkpoints are signed with the active key. During rotation, configured historical keys are accepted for verification of old event MACs and checkpoints; they are not used to sign new events. Up to 10 prior verification keys may be configured. Preserve required historical keys until retained records and external checkpoints no longer depend on them.

A successful cryptographic integrity check is narrower than truth or legal sufficiency. It cannot independently establish that a source is authoritative, the evidence is complete, the event occurred as described, or the legal interpretation is correct. A privileged attacker who can alter both the database and verification environment may exceed the protection offered by a local hash chain.

## Governance data model

- **AI systems:** tenant-owned records describing an AI system.
- **System versions:** versioned snapshots associated with a tenant-owned system.
- **Catalogue releases:** versioned collections of shared requirement records.
- **Requirements:** immutable reference records within a catalogue release.
- **Assessments:** tenant-scoped applicability records linked to a system, system version, and requirement release.
- **Supersession:** a new assessment can supersede a previous assessment with a recorded reason; assessment history is append-only.

The current browser console is read-only. Authorized administrators can create/update governance records through the API. Catalogue contents must be sourced, version-pinned, and reviewed; the presence of a catalogue API does not establish completeness or legal currency.

## Readiness semantics

The public /readyz route checks the primary audit ledger, the configured HMAC audit backend when enabled, loaded policy packs, and the configured rate-limiter backend. It returns 503 when a required check fails and reports whether the rate limiter uses a shared backend. It does not prove backup restoration, cross-instance consistency, legal compliance, or the truth of stored evidence. Consult the exact response and deployed commit.

## Deployment responsibilities

Operators remain responsible for:
- TLS, network policy, secrets, key rotation, and access review.
- Provider contracts, data residency, and provider-side retention.
- Application/proxy/observability log configuration.
- Durable storage, backups, restore tests, migrations, and disk monitoring.
- Threat modelling, penetration testing, incident response, and vulnerability management.
- Legal applicability analysis, human oversight, and any required conformity assessment.

See [render.yaml](../render.yaml), [SECURITY.md](../SECURITY.md), and [TURSO_REMOTE_STORAGE.md](TURSO_REMOTE_STORAGE.md).
