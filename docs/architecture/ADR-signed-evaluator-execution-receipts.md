# ADR: Signed Evaluator Execution Receipts

- **Status:** Proposed
- **Date:** 2026-12-04
- **Scope:** Evidence-chain evaluator provenance
- **Decision owner:** LTA maintainers

## Context

The evaluator manifest introduced in PR #11 binds caller-supplied evaluator metadata, input, output, and scoring-configuration digests into an evidence record. This makes later alteration detectable, but a caller can fabricate the metadata and matching digests. A SHA-256 digest establishes content identity; it does not establish who produced the content or whether an evaluator actually ran.

LTA must preserve this distinction in its API, verifier output, documentation, and compliance evidence.

## Decision

Introduce an optional, versioned **signed execution receipt**. The receipt is a signed statement from an evaluator execution identity and is accepted as independently attributable only when its signature verifies against a trust anchor supplied by an authorized trust administrator.

The initial signature profile should use Ed25519. The private signing key remains in the evaluator's controlled execution environment (preferably a KMS/HSM or workload identity service); LTA must never receive or persist private keys. LTA stores the receipt, signer key identifier, and verification result/provenance. The offline verifier receives an explicit trust bundle and performs signature verification without contacting LTA.

A receipt must bind, at minimum:

- receipt schema/version and signature algorithm;
- issuer/evaluator identity and immutable key identifier;
- evaluator artifact SHA-256;
- canonical evaluation input, output, and scoring-configuration SHA-256 digests;
- source digest and rule-definition digest/version where present;
- tenant and evidence-claim context (using stable identifiers or digests, not raw secrets);
- execution run identifier, issued-at time, and a unique nonce;
- execution environment/workload identity claims, when available.

The signature covers a domain-separated canonical byte representation of the complete receipt body. The signature and derived verification fields are excluded from the signed body. The canonicalization profile must be explicitly versioned and tested with cross-language test vectors; do not assume ordinary JSON serialization is universally canonical.

## Trust and key lifecycle

- Trust is external to the receipt. A self-declared public key included by the caller is not a trust anchor.
- The verifier must be given an explicit trust bundle mapping key IDs to public keys, evaluator identities, tenant/scope restrictions, validity windows, and revocation status.
- Key IDs are immutable and must not be reused after rotation.
- Verification checks algorithm allowlisting, key identity/scope, validity at receipt issuance, current revocation policy, signature, nonce format, and all bound evidence digests.
- Key enrollment, rotation, and revocation are privileged administrative operations with an auditable change history. The initial implementation should consume a provisioned trust bundle rather than silently trusting keys supplied in evidence requests.
- Offline verification reports which trust bundle/version was used. If trust material is absent or insufficient, the result is **unverified**, not valid.

## API and compatibility

- Existing evidence requests and legacy records remain valid and retain their current behavior.
- Caller-asserted evaluator manifests remain explicitly labelled `caller_asserted`.
- Signed receipts are optional initially. When supplied, malformed, revoked, out-of-scope, expired, or invalidly signed receipts fail closed.
- A valid signature establishes that the holder of the trusted signing key signed the receipt body. It does not, by itself, prove the evaluator was correct, the host was uncompromised, the declared artifact was actually loaded, or the underlying claim is true.
- Stronger execution assurance (measured boot, workload attestation, reproducible builds, or confidential-computing attestations) is a separate, later assurance profile and must not be implied by an Ed25519 signature alone.

## Verification result model

Keep separate outcomes for:
1. evidence-chain integrity;
2. receipt signature validity;
3. signer trust and scope;
4. receipt-to-evidence digest consistency;
5. evaluator execution assurance level;
6. claim truth (never inferred from cryptographic verification).

An offline verifier should return an explicit status such as `verified_signed_receipt`, `caller_asserted_only`, `unverified_missing_trust`, or `invalid_receipt`, together with machine-readable reason codes. It must not collapse these dimensions into one boolean.

## Security and privacy requirements

- Never log or persist private keys, API secrets, raw prompts, or unnecessary sensitive evaluation inputs.
- Bound receipt size and validate every field strictly; reject unknown fields in the signed schema.
- Prevent cross-tenant receipt replay by binding tenant and evidence context into the signed body.
- Enforce nonce uniqueness within the verifier's configured replay window where online state is available. Offline verification must clearly state that it cannot establish global non-replay without a trusted external nonce ledger.
- Use constant-time signature/digest comparison where applicable and a maintained cryptographic library; do not implement cryptographic primitives manually.
- Include positive, tampering, wrong-key, wrong-tenant, wrong-scope, revoked-key, expired-key, unsupported-algorithm, replay, malformed-input, and legacy-compatibility tests.

## Implementation sequence

1. Define the receipt schema and canonicalization test vectors.
2. Add a trust-bundle format and strict Ed25519 verification helper.
3. Add optional receipt ingestion and fail-closed verification when a receipt is supplied.
4. Bind the exact receipt body and signature into the evidence record hash.
5. Extend offline verification to accept an explicit trust bundle and report separate verification dimensions.
6. Add key lifecycle tooling and administrative audit events before enabling broad production enrollment.
7. Document limitations and publish a security review before describing the feature as execution attestation.

## Consequences

This design upgrades evidence from self-reported evaluator metadata to a verifiable signed statement from an enrolled signer. It creates an explicit trust-root and key-lifecycle responsibility. It still does not establish semantic correctness or trusted hardware execution; those require additional assurance mechanisms and independent validation.
