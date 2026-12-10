# Environment and Credential Boundaries

**Evidence snapshot:** 2026-12-10  
**Repository commit reviewed:** c14aebeeb1d352ae6011d069395e60c8e351542d  
**Scope:** configuration ownership and safe separation; this document does not contain secret values.

## Operating rule

Production, staging, CI, and pull-request previews are separate trust domains. Do not copy API keys, peppers, HMAC signing keys, historical HMAC keys, database tokens, or provider credentials between them. Store values only in the secret manager for the environment that consumes them. Repository files may name variables and describe their purpose; they must never contain live values.

A service-level environment-variable listing is not necessarily the complete effective environment. Linked Render environment groups and other inherited settings may contribute additional values. Confirm the exact scope before concluding that a variable is absent.

## Production — Render

The production Render service is `Lucid-Truth-Audit-` (`srv-dbilfmss728c73fl6nj0`). On 2026-12-10, its service-level variable-name listing contained:

- `AUDIT_HMAC_KEY`
- `LTA_API_KEY_PEPPER`
- `LTA_REDIS_URL`
- `LTA_TEST_API_KEY`

Only names were inspected; values were not exposed. This list does not include any inherited environment-group variables and must not be treated as the complete effective configuration.

### Credential roles

| Variable | Purpose | Handling |
|---|---|---|
| `LTA_TENANTS_JSON` | Preferred multi-tenant API-key configuration | Production tenant credentials only; do not duplicate in CI or previews |
| `LTA_API_KEY` / `LTA_DEFAULT_API_KEY` | Single-key fallback when tenant JSON is not configured | Production credential; tenant JSON takes precedence |
| `LTA_API_KEY_PEPPER` | Pepper used to hash tenant API keys | Persistent, environment-specific secret; changing it requires a planned credential re-hash/migration |
| `LTA_TEST_API_KEY` | Additive least-privilege test tenant | Keep synthetic and isolated; it is currently present at production service scope and should be reviewed for removal after confirming no production smoke-test or operational consumer depends on it |
| `AUDIT_HMAC_KEY` | Active HMAC signer for new audit events/checkpoints | Preserve the active signer; never regenerate through a blueprint as routine cleanup |
| `AUDIT_HMAC_PREVIOUS_KEYS` | Historical HMAC verification keyring | Retain only the prior keys required to verify retained history; never publish values or remove before full-chain verification and retention review |
| `LTA_REDIS_URL` | Optional shared Redis rate-limiter backend | A configured URL activates the Redis implementation; verify `/readyz` reports `rate_limiter_shared: true` and `rate_limiter_ok: true` before claiming shared enforcement |

The application loads tenant JSON before the single-key fallback. The dedicated test key is additive and does not replace the production tenant credential. Do not assume that the presence of `LTA_REDIS_URL` proves a successful Redis connection: readiness must pass its backend ping. The Redis implementation fails closed when a configured shared backend is unavailable; it must not silently downgrade to local counters.

**Current review evidence (2026-12-10):** the live `/readyz` endpoint returned `ready: true`, `database_ok: true`, `ledger_ok: true`, `hmac_audit_ok: true`, `rate_limiter_ok: true`, and `rate_limiter_shared: true`, with application version `2.4.1`. This confirms that the deployed application currently reaches its shared Redis rate-limiter backend. The Render connector still exposes only service-level variable names; it does not return secret values or linked environment-group contents. The complete effective environment and inherited credential scopes therefore remain unverified.

## Staging — GitHub Environment `LTA-STAGING-TURSO`

Use the dedicated GitHub Environment for remote-store validation. Its expected settings are:

- `LTA_AUDIT_DB_URL`
- `LTA_AUDIT_DB_AUTH_TOKEN`
- `LTA_HMAC_AUDIT_DB_URL`
- `LTA_HMAC_AUDIT_DB_AUTH_TOKEN`
- `AUDIT_HMAC_KEY`
- `AUDIT_HMAC_PREVIOUS_KEYS`

The primary ledger and HMAC database must be distinct. Keep staging credentials and key history isolated from production. The staging validator must verify the complete pre-existing HMAC history before any append-producing test begins. If preflight or historical verification fails, stop without appending test records. A staging pass does not prove production configuration or production historical integrity.

## CI — GitHub Actions

CI should use synthetic, disposable credentials and isolated test databases. Workflow fallback keys are test fixtures, not production credentials. The live smoke-test workflow consumes GitHub repository secrets `LTA_API_KEY` and `LTA_SHADOW_KEY` to call production; those secrets must match the intended production credentials and must never be printed in logs. The workflow does not reference `LTA_TEST_API_KEY`. However, the application configuration explicitly consumes `LTA_TEST_API_KEY` and adds a separate least-privilege tenant (`lta-rate-limit-test`, role `client`, mock provider, default limit 5 requests/minute). Because the variable is present at production service scope and the application uses it, it is **not an unused variable**. Do not remove it as generic cleanup; retire it only if the dedicated production rate-limit test tenant is intentionally being discontinued and any manual/external test clients have been checked.

Do not use production API keys, peppers, HMAC signers, historical keyrings, or database tokens as generic unit-test defaults. Keep append-producing remote validation in its explicitly gated staging workflow, not ordinary push-triggered CI.

## Pull-request previews

Each preview is a separate deployment. Do not assume that a preview inherits the correct production or staging variables. Use synthetic preview credentials and isolated, disposable data stores. Do not provision a preview with production HMAC keys, API keys, peppers, or database tokens merely to make a health check pass.

As of this evidence snapshot, Render listed previews for open PRs #66, #42, #40, #36, #15, #14, #13, and #4. Their continued existence is not evidence that they are unused. Do not suspend or delete a preview until its PR state and any active review or validation dependency have been checked.

## Safe change sequence

1. Identify the consuming workflow or service and the exact secret scope.
2. Verify the current consumer behavior and whether any workflow depends on the variable.
3. Add or validate the replacement in the destination scope without exposing its value.
4. Run the relevant non-destructive configuration and readiness checks.
5. Move consumers deliberately, then remove obsolete variables only after confirming they have no remaining readers.
6. For HMAC keys, verify the complete retained history with the active and prior keyring before changing or retiring any key.
7. Record the resulting names, scopes, verification evidence, and remaining uncertainty—never the values.

## Explicit non-actions in this review

- No Render environment variable was added, changed, or deleted.
- No API key, pepper, HMAC key, historical key, or database token was rotated.
- No service was restarted, redeployed, suspended, or deleted.
- No preview service was removed.
- No staging writer or production audit database was modified.
