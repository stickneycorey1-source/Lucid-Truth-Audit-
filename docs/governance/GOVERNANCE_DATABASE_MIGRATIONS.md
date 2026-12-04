# Governance database migration and recovery procedure

## Current release contract

The governance inventory uses a separate SQLite database configured by
`LTA_GOVERNANCE_DB_PATH`. The current schema version is **2**.

The application initializes a new, empty database at the current schema version.
If the database already contains a different schema version, startup fails closed
with an unsupported-schema error. The application does not automatically migrate,
downgrade, or reset an existing governance database.

This is intentional. Do not change the schema-version guard to silently accept an
older or newer version.

## Before the first production enablement

1. Confirm the target path is on the intended persistent storage and is not an
   ephemeral container filesystem.
2. Confirm the database file is new or has been independently inspected and
   explicitly approved for this release. Do not point this release at an
   unverified existing database.
3. Confirm the service's database path and persistent-storage configuration.
4. Record the deployed application commit and the expected schema version (2).
5. Verify readiness reports both the gateway audit ledger and governance
   database healthy after startup.
6. Run the governance API tests and the production smoke test. The existing
   nine-check gateway smoke test does not by itself exercise governance CRUD,
   tenant isolation, or governance-event persistence.

## Required procedure for a future schema change

Every schema change that is not compatible with schema version 2 must ship with
an explicit, reviewed migration before it is enabled against an existing
production database.

The migration change must include:

- A numbered, one-way migration from each supported prior schema version.
- A documented precondition and postcondition for every migration.
- Tests against a real temporary SQLite database created with the prior schema,
  including populated records and governance events.
- Tenant ownership and foreign-key integrity checks.
- Verification that immutable version rows and append-only event history are
  preserved; any intentional transformation must be fully specified and tested.
- Atomic migration behavior, with rollback on failure and no partial version
  advancement.
- A clear policy for unsupported, skipped, and newer schema versions.
- A recovery procedure tested against a copy of the database.

Do not deploy application code that expects a new schema until the migration has
been reviewed and the maintenance/rollback procedure is ready.

## Backup and restore controls

Before migration or other maintenance:

1. Stop or otherwise quiesce application writes to the governance database.
2. Create a consistent SQLite backup using SQLite's backup mechanism (for
   example, the `.backup` command or the SQLite backup API). Do not assume that
   copying only the main database file while WAL mode is active captures all
   committed data.
3. Store the backup encrypted, access-controlled, and separately from the
   service's live persistent disk.
4. Record the backup timestamp, source database path, application commit, and
   schema version. Verify the backup by opening a separate copy and checking
   its schema and representative records.
5. Keep the original database unchanged until post-migration validation passes.

For restoration, stop writes, preserve a copy of the failed database for
investigation, restore the verified backup, and validate schema version,
foreign-key integrity, expected tenant-scoped records, governance events, and
application readiness before reopening writes.

A persistent disk is storage, not a complete backup or disaster-recovery plan.
Retention, encryption, off-site backup frequency, restore-point objectives, and
restore-time objectives must be set by the service operator.

## Operational limitations

- No automatic schema migration is currently implemented.
- No migration from schema version 1 to 2 is currently provided.
- The application must not be pointed at a version-1 database until a reviewed
  migration is implemented and tested.
- SQLite triggers enforce append-only/immutable behavior through ordinary
  database operations. They are not cryptographic tamper evidence against an
  operator who can modify the database file or schema.
- The API actor identifier currently fingerprints an API-key principal; it does
  not identify or authenticate a natural person.

This document is an operational release procedure, not evidence that a backup,
restore, migration, or disaster-recovery exercise has been performed.
