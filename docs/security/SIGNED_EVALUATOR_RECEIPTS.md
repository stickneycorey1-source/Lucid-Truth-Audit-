# Signed Evaluator Execution Receipts

## Scope

LTA accepts an optional signed evaluator receipt on an evidence record. The
initial profile uses Ed25519 and the `cryptography` package. The evaluator
holds the private key; LTA receives only the receipt and a provisioned trust
bundle containing public keys.

A valid signature means that the holder of an enrolled key signed the receipt
body. It does not prove that the declared evaluator binary was loaded, that
the execution host was uncompromised, that the evaluator was correct, or that
the underlying claim is true.

## Trust configuration

Provision the JSON trust bundle to the service as the
`LTA_EVALUATOR_TRUST_BUNDLE_JSON` environment variable. Do not put private
keys in this variable, in LTA, or in evidence requests. The bundle must be
managed through an administrator-controlled secret/configuration process.

Example structure (the public key value must be the Base64 encoding of the
32-byte raw Ed25519 public key):

```json
{
  "schema_version": 1,
  "bundle_id": "production-evaluator-trust-v1",
  "keys": [
    {
      "key_id": "risk-evaluator-key-2026-01",
      "public_key": "<base64-encoded-32-byte-public-key>",
      "evaluator_id": "risk-evaluator",
      "tenant_ids": ["tenant-a"],
      "not_before": "2026-01-01T00:00:00Z",
      "not_after": "2027-01-01T00:00:00Z",
      "revoked": false
    }
  ]
}
```

Key IDs are immutable. Rotation requires a new key ID. Revoked keys are
rejected. Trust is never established from a public key embedded in a receipt.

## Receipt envelope

The request field `signed_execution_receipt` has exactly two top-level fields:
`body` and `signature`. The signature is Base64-encoded Ed25519 output over:

```text
"LTA-SIGNED-EVALUATOR-RECEIPT\\0v1\\0" + UTF8(canonical_json(body))
```

The canonical JSON profile is UTF-8, sorted object keys, no insignificant
whitespace, no NaN/Infinity, and unescaped Unicode. Its identifier is
`lta-json-sort-v1`. The signed body has a strict field allowlist:

- `schema_version`: integer 1
- `canonicalization`: `lta-json-sort-v1`
- `algorithm`: `Ed25519`
- `evaluator_id`, `evaluator_version`, `key_id`
- `tenant_id`, `evidence_id`
- `claim_sha256`: SHA-256 of the UTF-8 claim string
- `evaluator_artifact_sha256`
- `evaluation_input_sha256`, `evaluation_output_sha256`,
  `scoring_configuration_sha256`: SHA-256 of each canonical JSON object
- `source_sha256`
- `rule_definition_sha256`: lowercase digest or null when no rule definition exists
- `run_id`, `issued_at` (timezone-aware RFC 3339), `nonce`
- `environment`: object or null

All SHA-256 values are 64 lowercase hexadecimal characters. The nonce is
16–128 URL-safe alphanumeric, underscore, or hyphen characters. The receipt
must bind the exact tenant and evidence ID; the evidence ID is taken from the
signed body when one is not separately supplied.

## Ingestion and offline verification

When a receipt is supplied, ingestion fails closed unless the configured
trust bundle validates the signer, tenant scope, key validity at issuance,
signature, and all receipt-to-record digests. The exact receipt and the
verification result are included in the hash-chained payload.

Offline verification uses
`EvidenceChainStore.verify_records(records, trust_bundle=...)`. Omitting the
trust bundle returns `unverified_missing_trust`; it does not treat the
signature as valid. Legacy evaluator manifests remain
`caller_asserted_only`. Chain integrity and receipt trust are reported as
separate dimensions. The verifier always reports
`claim_truth_verified: false`.

Online ingestion records accepted nonces in the configured evidence SQLite
store under a tenant/key/nonce uniqueness constraint. A repeated nonce for the
same tenant and key is rejected transactionally. This protection is scoped to
the configured database; it is not a distributed replay ledger across
independent database replicas. Offline verification reports
`nonce_replay_checked: false` because an exported record alone cannot prove
global non-replay.

## Operational controls

- Keep private signing keys in the evaluator's KMS/HSM or workload identity
  boundary; never send them to LTA.
- Restrict trust-bundle write access and audit every enrollment, rotation, and
  revocation change.
- Use tenant-scoped keys or explicit tenant allowlists.
- Rotate keys with a new immutable key ID and revoke compromised keys.
- Do not claim hardware-backed execution assurance unless a separate
  attestation profile verifies measured workload evidence.
