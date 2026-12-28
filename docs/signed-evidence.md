# Signed evaluator evidence

This feature is implemented in the deployed `lta.app:app` runtime. It accepts an externally signed evaluator receipt with an evidence record and persists the receipt, verification result, and evidence metadata in the primary audit hash chain.

## Endpoints

All endpoints require tenant authentication unless stated otherwise.

- `POST /v1/evidence` — verify and append one signed evidence record.
- `GET /v1/evidence?limit=100` — list the authenticated tenant's signed evidence records.
- `GET /v1/evidence/verify` — admin-only verification of the shared audit hash chain.
- `GET /v1/evidence/export` — admin-only NDJSON export; optional `tenant_id` filter.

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

This endpoint stores the receipt in the primary audit hash chain. It does not currently create a separate HMAC audit event or claim that an HMAC checkpoint covers the receipt. A verifiable cross-reference to the secondary HMAC chain is a separate integration item.

## Assurance boundary

A valid receipt establishes that a trusted enrolled Ed25519 key signed a statement whose declared bindings match the submitted evidence. It does not independently prove that the evaluator executed, that the source bytes were fetched or authenticated by Truvell, or that the evaluated claim is true. The API explicitly returns `claim_truth_verified: false` where applicable.
