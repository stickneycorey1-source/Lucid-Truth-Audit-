# API Reference — Truvell / LTA v2.4.2 candidate (updated for v2.4.3 (tagged and published as Latest on GitHub; live production deployment verification pending); last verified production baseline: v2.4.2)

Base URL: `https://api.truvell.live`

Production interactive OpenAPI/Swagger documentation is disabled by default. This file is the repository-maintained route summary. Request schemas should be checked against the source at the exact release/commit being deployed.

## Authentication

The main API uses a configured tenant or administrator API key in `X-API-Key`. The server must have a matching key configured. Routes marked **Admin** require the administrator role. Shadow ingestion uses its separately configured shadow credential and authentication dependency; do not assume a tenant API key is interchangeable.

API-key principal IDs identify configured credentials, not verified natural persons. Protect keys as secrets and transmit them only over HTTPS.

## Runtime and policy routes

| Method | Path | Access | Behavior |
|---|---|---|---|
| GET | `/healthz` | Public | Liveness, service name, version, policy count |
| GET | `/readyz` | Public | Checks audit ledger, loaded policy packs, and configured rate-limiter backend; returns 503 if any check fails. Reports `rate_limiter_shared` to distinguish Redis from local in-process mode. |
| GET | `/version` | Public | Commit/build metadata |
| GET | `/v1/policies` | Tenant | Tenant identifier and loaded policy-pack list |
| POST | `/api/v1/guard` | Tenant | Processes one `model_input` with optional metadata through the configured guard pipeline |
| POST | `/v1/chat/completions` | Tenant | OpenAI-style chat-completions request through the configured provider and policy pipeline |
| POST | `/v1/shadow/ingest` | Shadow credential | Evaluates a submitted prompt, hashes it, and records the digest and associated metadata; responds 202 |

The guard and chat-completions routes accept optional `X-LTA-Policy` and `X-LTA-Provider` headers. Authorization rules in the running code determine whether overrides are accepted. In v2.4.3 (live production deployment verification pending), if pre-execution audit persistence fails, protected execution routes return HTTP `503` with `audit.pre_execution_unavailable`.

### Shadow-ingestion response

The endpoint returns an acceptance/evaluation status, audit persistence status, audit identifier, request identifier, input SHA-256 digest, policy/provenance metadata, decision fields, redaction labels, and latency. A response may indicate degraded or unpersisted audit status; callers must inspect these fields rather than treating HTTP 202 alone as proof of successful persistence.

The endpoint does not return the raw prompt. Its digest is not anonymization and should still be treated as potentially linkable metadata.

## Audit routes

| Method | Path | Access | Behavior |
|---|---|---|---|
| GET | `/v1/audit/verify` | Admin | Verifies the SHA-256 audit chain and reports total entries and first broken sequence, if any |
| GET | `/v1/audit/export` | Admin | Exports audit records as NDJSON; optional `tenant_id` query filter |
| GET | `/v1/audit/events` | Tenant | Lists HMAC audit events; returns 503 if HMAC audit is not configured |
| POST | `/v1/audit/checkpoint` | Tenant | Records an HMAC checkpoint event and returns a checkpoint; returns 503 if not configured |
| POST | `/v1/audit/checkpoint/verify` | Tenant | Verifies a supplied checkpoint for the authenticated tenant; returns 503 if not configured |
| GET | `/metrics` | Admin | Prometheus metrics |

The SHA-256 ledger and optional HMAC event log are distinct mechanisms. A successful chain check establishes integrity relative to the records and verification context available to the service; it does not establish source truth, authority, completeness, or legal sufficiency.

## Governance routes

All governance routes require an authenticated tenant. Read operations are tenant-scoped where system or assessment records are involved. Create/update operations listed below require the administrator role.

| Method | Path | Access | Behavior |
|---|---|---|---|
| POST | `/api/v1/governance/systems` | Admin | Create an AI-system record |
| GET | `/api/v1/governance/systems` | Tenant | List systems; supports `limit` and `cursor` |
| GET | `/api/v1/governance/systems/{system_id}` | Tenant | Retrieve a tenant-owned system |
| PATCH | `/api/v1/governance/systems/{system_id}` | Admin | Update permitted metadata using optimistic record-version checking |
| GET | `/api/v1/governance/systems/{system_id}/versions` | Tenant | List system versions |
| POST | `/api/v1/governance/systems/{system_id}/versions` | Admin | Create a system version |
| GET | `/api/v1/governance/requirements` | Tenant | List catalogue records; supports pagination and jurisdiction, legal-instrument, and release filters |
| GET | `/api/v1/governance/requirements/{requirement_id}` | Tenant | Retrieve a catalogue requirement |
| POST | `/api/v1/governance/systems/{system_id}/requirements` | Admin | Append a requirement applicability assessment |
| GET | `/api/v1/governance/systems/{system_id}/requirements` | Tenant | List system assessments |
| GET | `/api/v1/governance/requirement-assessments/{assessment_id}` | Tenant | Retrieve a tenant-owned assessment |

Requirement catalogue records are shared reference data. System and assessment records are tenant-scoped. Requirement records are immutable and assessments are append-only; a correction is represented through a superseding assessment rather than silent mutation.

## Error handling and operational guidance

Validation failures generally return 422; missing resources return 404; conflicts return 409; unavailable optional HMAC functionality returns 503; readiness returns 503 when dependencies or policies are unavailable. Consult the actual response body and source version for exact error codes.

Use `/healthz` for liveness and `/readyz` for readiness. Neither endpoint is a security certification. The live endpoints are:

- [Health](https://api.truvell.live/healthz)
- [Readiness](https://api.truvell.live/readyz)
- [Governance console](https://truvell.live/dashboard)
