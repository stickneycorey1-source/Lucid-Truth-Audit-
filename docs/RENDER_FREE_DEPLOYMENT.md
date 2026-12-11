# Free Render deployment with remote audit storage

## Purpose

This deployment profile keeps the existing Render web service on the Python runtime and Free plan. It does not create a paid service, attach a persistent disk, change the live service, or rotate any production credential.

Render's free filesystem is ephemeral. Do not treat local SQLite files on this plan as durable audit storage.

## Required storage configuration

The application supports two independent Turso databases:

| Environment variable | Purpose |
|---|---|
| `LTA_AUDIT_DB_URL` | Primary SHA-256 hash-chain ledger URL |
| `LTA_AUDIT_DB_AUTH_TOKEN` | Database-scoped token for the primary ledger |
| `LTA_HMAC_AUDIT_DB_URL` | Separate HMAC event/checkpoint database URL |
| `LTA_HMAC_AUDIT_DB_AUTH_TOKEN` | Database-scoped token for the HMAC database |
| `AUDIT_HMAC_KEY` | Existing HMAC signing key, at least 32 UTF-8 bytes |
| `LTA_API_KEY_PEPPER` | Existing API-key hashing pepper; preserve its value |
| `LTA_API_KEY` / `LTA_TENANTS_JSON` | Existing tenant authentication configuration |
| `LTA_SHADOW_KEY` | Shadow-ingestion credential, if enabled |

Create two separate Turso databases and use a database-scoped token for each. Never reuse one database's token for the other. Keep all secret values in Render's secret environment settings; do not commit or paste them into GitHub.

The application validates that each remote URL has its matching token. If the remote settings are not present, the deployment must not be represented as having durable audit storage.

## Activation and verification gates

Before enabling this configuration in production:

1. Create the two Turso databases and obtain their database URLs and scoped auth tokens.
2. Add the four database settings to the existing production service without replacing its environment.
3. Confirm the existing API-key pepper and HMAC signing key remain unchanged.
4. Deploy the intended reviewed commit.
5. Verify the effective backend for both stores using authenticated diagnostics.
6. Append and read a test audit event; verify the full SHA-256 chain and HMAC chain.
7. Create and verify an HMAC checkpoint.
8. Verify records remain after a controlled restart/redeploy.
9. Complete two-instance concurrency and bounded failure/recovery tests before claiming multi-instance durability.

A passing preview test is not production activation evidence. A healthy `/healthz` or `/readyz` response alone does not prove durable storage, backup recovery, or multi-instance correctness.

## Scope and limitations

This profile makes the primary audit ledger and HMAC event store eligible for remote persistence. It does not automatically migrate or make durable every other SQLite-backed component, including governance or inquiry data. Those stores must be inventoried and migrated separately if they need restart/redeploy durability.

The rate limiter is process-local unless a separately verified shared Redis backend is configured. The free plan is not a substitute for a multi-instance production deployment, and free-tier provider quotas and availability can change.

The remote driver is pinned in `requirements.txt` and is still an integration risk. Keep the existing Turso validation record and outstanding live release gates current. Do not claim certification, legal compliance, or complete production resilience from this deployment profile.
