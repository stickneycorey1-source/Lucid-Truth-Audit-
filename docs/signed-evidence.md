# Signed evaluator evidence

> **Release status:** Candidate implementation on draft PR #86. This feature is not part of the deployed v2.4.2 release. Do not configure production trust-bundle secrets or send production evidence to these endpoints until the change is reviewed, merged, and deployed through the approved release process.

This document describes the proposed signed-evidence API and its security boundaries. The integration branch is based on the durable pre-provider audit-intent gate from PR #84.

## Endpoints

All endpoints require tenant authentication unless stated otherwise.

- `POST /v1/evidence` — verify and append one signed evidence record.
- `GET /v1/evidence?limit=100` — list the authenticated tenant's signed evidence records.
- `GET /v1/evidence/verify` — admin-only verification of the shared audit hash chain.
- `GET /v1/evidence/export` — admin-only NDJSON export; optional `tenant_id` filter. Each row reports the independently verified HMAC link, event ID/MAC, and an event-pinned signed checkpoint when present.
- `POST /v1/evidence/hmac/reconcile` — admin-only, idempotent repair of missing secondary HMAC links; accepts optional `tenant_id` and bounded `limit`.

A successful submission returns the evidence ID, audit ID, sequence ID, entry hash, and receipt verification result. A duplicate receipt nonce or reused evidence ID for the same tenant returns HTTP 409. Invalid evidence or receipt bindings return HTTP 422. Missing trust configuration or persistence failures fail closed with HTTP 503.

## Render configuration

Set `LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON` on the Render service. The variable is declared as `sync: false` in `render.yaml`; the trust bundle value must be provisioned separately. It contains public verification keys only. Never place evaluator private signing keys in Truvell or in this repository.

Trust bundle shape:

```json
{
  "schema_version": 1,
  "bundle_id": "production-evaluator-keys-2026-01",
  "keys": [
    {
      "key_id": "risk-evaluator-key-2026-01",
      "public_key": "<base64url-encoded 32-byte Ed25519 public key>",
      "issuer": "approved-evaluator-issuer",
      "evaluator_id": "risk-evaluator",
      "tenant_ids": ["tenant-a"],
      "not_before": "2026-01-01T00:00:00Z",
      "not_after": "2027-12-31T23:59:59Z",
      "revoked_at": null
    }
  ]
}
```

Each key is scoped to an issuer, evaluator, and explicit tenant list. Key validity timestamps must include a timezone. A currently revoked key is rejected. The verifier checks the key's validity at the receipt's asserted issuance time; `issued_at` is signer-provided and is not an independent trusted timestamp.

### Key rotation, revocation, and rollback

1. Generate the replacement Ed25519 key in the evaluator's approved external KMS/HSM or isolated signer environment. Export only its public key; never export or upload the private key to Truvell, GitHub, or Render.
2. Prepare a new versioned trust bundle with a unique `bundle_id`, unique `key_id`, the exact issuer/evaluator identity, minimal `tenant_ids`, and timezone-qualified validity bounds. During a planned rotation, keep the old public key enrolled while the new key is validated.
3. Update `LTA_SIGNED_RECEIPT_TRUST_BUNDLE_JSON` through the approved Render secret-management path. Review the effective service and linked environment-group configuration so an inherited value cannot shadow the intended bundle. Restart/deploy only through the normal approved release process, then verify a synthetic signed receipt for the intended tenant.
4. After the new key is confirmed in use, revoke the old key by publishing a new trust-bundle version with its `revoked_at` set. The verifier currently rejects a revoked key even for a historically issued receipt; preserve the old bundle as a protected audit artifact if historical reconstruction is needed.
5. For a non-compromise configuration error, rollback by restoring the last known-good public trust-bundle version and re-verifying a synthetic receipt. Never restore a key suspected of compromise. For compromise, revoke the key and issue a replacement instead of rolling back to it.

Bundle changes must be reviewed and recorded with the bundle ID, key IDs, tenant scope, activation time, approver, and rollback reference. Do not put private-key material, API tokens, or signing credentials in the bundle.

## Receipt-to-evidence binding

The Ed25519 receipt binds:

- authenticated tenant ID and evidence ID;
- evaluator ID and evaluator artifact SHA-256;
- RFC 8785 JCS SHA-256 digests of evaluation input, output, and scoring configuration;
- source SHA-256; and
- the optional RFC 8785 JCS digest of the rule definition.

The request's `evaluation_input` must contain values exactly matching the submitted `claim`, `source_uri`, `evidence_summary`, and `evidence_type`. When a rule definition is supplied, it must contain `rule_id` and `rule_version` matching the request metadata. This prevents unsigned request metadata from being presented as evaluator-bound data.

The receipt body uses the receipt schema implemented in `app/signed_receipts.py`. Its nonce must be a canonical UUIDv4.

## Persistence and replay protection

The primary audit database stores the audit event, nonce reservation, and tenant-scoped evidence-ID reservation in one write transaction. The transaction uses the same serialized write path as the existing audit hash chain. When the primary database is the production Turso instance, separate application instances are designed to share nonce and evidence-ID state. The current automated concurrency tests exercise separate connections to one SQLite file; a production release still requires a deployment-like Turso integration test. A local SQLite configuration provides coordination only among processes sharing that same database file.

Evidence records are tenant-scoped on read. Verification and bulk export are admin-only. Exported records include the complete signed receipt and should be handled as sensitive audit evidence.

## Primary-to-HMAC audit linkage

After the primary evidence append commits, Truvell appends a secondary HMAC event with event type `evidence.signed_receipt.accepted` and the exact primary `entry_hash` as its reference. Intake returns the HMAC event ID and MAC with `covered: false` and `status=pending_reconciliation`. After reconciliation or during export, the event-pinned signed checkpoint is returned and verified against the secondary HMAC chain before the API reports `covered: true`.

The two chains remain independently verifiable. `GET /v1/evidence/verify` reports primary SHA-256 chain integrity and secondary HMAC chain integrity as separate results; a valid primary chain does not imply a valid HMAC chain.

The primary append is the commit point. The API then appends the secondary HMAC event idempotently but deliberately returns `hmac_linkage.status=pending_reconciliation` and `covered=false`; it does not synchronously rescan the entire HMAC chain on every intake request. This keeps submission latency bounded as the audit history grows and avoids claiming chain coverage before full verification. It does not ask the client to resubmit the receipt, because the receipt nonce has already been consumed. An administrator can call `POST /v1/evidence/hmac/reconcile`; the operation uses a tenant/event/reference idempotency check inside the HMAC write transaction, verifies the HMAC chain once per batch, and reports coverage only for links whose event-pinned checkpoint is verified. Use the returned `next_before_seq_id` to continue older batches until `recovery_complete` is true. Exports independently verify the HMAC chain once per export and explicitly mark absent or unverifiable links as not covered.

A checkpoint is generated for the exact HMAC event ID rather than a later tenant tail. This makes the exported checkpoint reference directly auditable and prevents the export from implying coverage based only on a checkpoint that may not include the linked event. The HMAC checkpoint is a secondary integrity attestation; it does not alter the immutable primary evidence record.

The application-level tests use isolated SQLite databases. The opt-in `tests/test_signed_evidence_turso_integration.py` suite exercises the same invariants against a dedicated non-production Turso database using two independent `AuditLedger` instances/connections: concurrent same-nonce submissions (exactly one accepted), tenant-scoped evidence-ID uniqueness, rollback of both nonce and evidence-ID reservations when an injected audit-event insert failure occurs after both reservations, and reconnect/recreation behavior.

Run the integration suite only with a disposable non-production Turso database. Configure `LTA_TEST_TURSO_AUDIT_DB_URL`, `LTA_TEST_TURSO_AUDIT_DB_AUTH_TOKEN`, `LTA_TEST_TURSO_DATABASE_LABEL` (must start with `nonprod-`, and the database hostname must also start with `nonprod-` under `turso.io`), and `LTA_TEST_TURSO_NONPROD_CONFIRM=YES` in the test runner's secret environment, then run:

```bash
pytest -q tests/test_signed_evidence_turso_integration.py
```

The suite appends uniquely named test rows and does not clear or reset the database. In GitHub Actions, store the URL and auth token as repository secrets named `LTA_TEST_TURSO_AUDIT_DB_URL` and `LTA_TEST_TURSO_AUDIT_DB_AUTH_TOKEN`, and set the repository variable `LTA_TEST_TURSO_DATABASE_LABEL`. The CI workflow exposes these values only to the full test-suite step. If all three are absent, the integration tests skip; partial configuration or an incorrectly labeled/non-Turso target fails closed. Never point these variables at the production ledger. A passing run against this dedicated database is still required and must be recorded before release.

## Assurance boundary

A valid receipt establishes that a trusted enrolled Ed25519 key signed a statement whose declared bindings match the submitted evidence. It does not independently prove that the evaluator executed, that the source bytes were fetched or authenticated by Truvell, or that the evaluated claim is true. The API explicitly returns `claim_truth_verified: false` where applicable.
