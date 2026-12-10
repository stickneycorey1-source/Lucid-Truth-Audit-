# Remote Turso audit storage

LTA can use two independent remote Turso databases: one for the SHA-256 hash-chained primary audit ledger and one for the HMAC event log/checkpoints. The databases must remain separate because both stores own an `audit_events` table with different schemas.

## Environment variables

Configure the primary ledger with a database-scoped token for the `lucid-truth-audit` database:

- `LTA_AUDIT_DB_URL=libsql://<primary-database-host>`
- `LTA_AUDIT_DB_AUTH_TOKEN=<primary-database-scoped-token>`

Configure the HMAC audit store with a different database-scoped token for `lucid-truth-hmac`:

- `LTA_HMAC_AUDIT_DB_URL=libsql://<hmac-database-host>`
- `LTA_HMAC_AUDIT_DB_AUTH_TOKEN=<hmac-database-scoped-token>`
- `AUDIT_HMAC_KEY=<existing-random-HMAC-key-at-least-32-characters>`
- AUDIT_HMAC_PREVIOUS_KEYS=["<prior-key-1>","<prior-key-2>"] (optional JSON array of historical keys used only to verify existing records and checkpoints)

For compatibility with the shorter names already used during initial setup, the application also accepts `TURSO_DATABASE_URL`, `TURSO_AUTH_TOKEN`, `TURSO_HMAC_DATABASE_URL`, and `TURSO_HMAC_AUTH_TOKEN`. When both naming styles are present, the `TURSO_*` value takes precedence.

Keep both database tokens and the HMAC key in the hosting provider's secret environment-variable store. Do not commit them, place them in a `.env` file tracked by Git, or send them in issue/PR text. Do not reuse one database's token for the other database.

The URL variables above take precedence over the legacy local SQLite path variables. When a remote URL is configured without its matching token, settings validation fails at startup. The HMAC remote store also requires `AUDIT_HMAC_KEY`; it is not silently disabled.

## Driver and transaction behavior

Remote access uses the pinned `turso-serverless` Python DB-API driver. Its upstream package currently labels itself beta (0.1.x), so the remote backend must be treated as an integration candidate until live Turso tests, concurrency tests, recovery tests, and dependency/security review pass. Local SQLite remains the default and continues to use SQLite WAL and `synchronous=FULL` for the HMAC file store. Remote connections do not attempt local-only WAL or filesystem permission pragmas.

Both append paths use explicit write transactions. The primary ledger acquires the write transaction before reading the latest sequence/hash and inserting the next row; the HMAC log already uses `BEGIN IMMEDIATE` before sequence allocation. This is required to preserve chain continuity when multiple application instances append concurrently. HMAC verification reads the chain in a single read transaction for a consistent snapshot.

## Activation gate

Do not switch the production service to these URLs until both tokens have been added to the host's secret environment settings and the deployment candidate has passed live checks against both databases. Required checks include schema initialization, append/read round-trip, full SHA-256 chain verification, HMAC verification, checkpoint create/verify, concurrent multi-instance appends, restart persistence, and failure-mode behavior. A passing local SQLite test suite does not establish remote Turso or production durability.


## Validation evidence

The dated [Turso remote storage validation record](TURSO_REMOTE_STORAGE_VALIDATION.md) captures the PR #47 merge, post-merge CI results, authenticated preview diagnostics, checkpoint verification, and the production deployment snapshot. It explicitly distinguishes single-instance preview concurrency from the still-required two-instance test and records the controlled failure/recovery drill as outstanding.

Do not treat preview success or a healthy production readiness endpoint as proof that production is using Turso. Confirm the deployed commit and effective environment configuration (including linked environment groups) before considering any production storage change.

During HMAC key rotation, keep the new signing key in AUDIT_HMAC_KEY and provide every still-needed historical key in AUDIT_HMAC_PREVIOUS_KEYS as a JSON array of strings. New events and checkpoints are signed only with the current key; verification accepts the current and configured historical keys. Do not remove a prior key until all records and externally retained checkpoints signed by it have been migrated or retired under an independently approved retention process. The application never rewrites historical MACs. Store this variable as a secret; never commit actual key values.
