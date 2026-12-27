# Truvell-managed Gemini receipt signer

**Status:** implementation proposal; not production-enabled  
**Scope:** isolated Ed25519 signing core for Gemini evaluation provenance

## Trust statement

The signer identity is `truvell-gemini-evaluator`, with evaluator ID
`gemini-evaluator`. This is a Truvell-managed signing identity. It is **not**
a Google-issued key, Google attestation, or proof that Google cryptographically
signed the response.

A valid receipt establishes only that the configured Truvell signing backend
signed the canonical receipt body. It does not independently prove Gemini ran,
that a declared model/artifact was loaded, that the host was uncompromised, or
that the evaluation claim is true. The existing verifier therefore continues
to report `execution_assurance=signed_statement_only` and
`claim_truth_verified=false`.

## Component boundary

`tools/gemini_receipt_signer/` contains a library-only signing core. It has no
HTTP listener, Gemini client, key generation, private-key serialization, key
file reader, or production secret configuration. The evaluation orchestrator
must construct a record only after it has authenticated and captured the
Gemini request/response lifecycle. The record binds the tenant, evidence ID,
evaluator artifact digest, input/output digests, scoring-configuration digest,
optional source/rule digests, run ID, and workload identity.

The signer accepts an injected Ed25519 backend. A production backend must be
implemented and operated outside the Truvell API process, preferably using a
non-exportable key in an approved KMS/HSM or a separately isolated signing
service. Do not put a production private key in this repository, a PR, a
container image, a Render environment variable, or the Truvell API process.
The included tests use ephemeral in-memory keys only.

## Trust enrollment

The signer can emit public-key metadata for a trust-bundle entry. This does
not enroll the key. A trust administrator must independently verify the
signing service identity, tenant scope, validity interval, and key lifecycle
before adding the public key to the verifier's trust bundle. Private keys must
remain outside Truvell. Key rotation uses a new immutable key ID; revocation
must be reflected in the provisioned trust bundle.

## Required production work before activation

1. Select and threat-model the isolated signing host and approved key-custody
   backend; document IAM, operator access, audit logging, rotation, revocation,
   backup, and incident response.
2. Implement a backend adapter that invokes the chosen key service without
   exporting private key material.
3. Authenticate the evaluation orchestrator to the signer with workload
   identity or mutually authenticated service credentials; enforce tenant and
   evaluator allowlists at the service boundary.
4. Bind the actual captured Gemini request/response digests, model identifier,
   model version where available, prompt/template digest, tool/evidence
   references, run ID, and scoring configuration. Do not accept arbitrary
   client-submitted claims as authoritative evaluation records.
5. Add service-level authorization, rate limits, request-size bounds,
   replay/idempotency behavior, structured secret-safe logging, and failure
   handling. Signing must fail closed.
6. Run interoperability tests against the existing verifier and the dedicated
   non-production Turso replay ledger. Complete the HMAC cross-chain linkage
   and the remaining gates in Issue #78.
7. Obtain independent security review and explicit release approval before
   provisioning a production trust bundle or enabling production traffic.

## Current implementation boundary

This PR supplies the schema-compatible signing core and ephemeral-key tests.
It does not deploy a signer, provision trust, create production keys, change
Render, integrate the Gemini API, or close Issue #78. It must not be marketed
as independent Gemini attestation.
