# Issue #71 — 32-case architecture coverage crosswalk

**Status:** Evidence mapping only; no test execution claimed.  
**Repository baseline:** `b551ceffb3aefc75036feaa1eaeb61ef5766f911`  
**Specification baseline:** `981ba583a4b8fc4c778cb97ad582d6b67bc40c7d`  
**Scope:** 22 negative cases and 10 positive controls defined by the V8.9.8 Rev 2 architecture specification.

## Reconciliation rule

The specification predates the current repository baseline. A test is credited only when its assertion directly exercises the specified behavior. Similar-purpose tests are marked partial/indirect and are not counted as coverage. “No direct node identified” means the inspected current-main test modules did not expose a matching test; it is not proof that no implementation exists anywhere in the repository.

## Case-by-case crosswalk

| Spec ID | Threat / case | Required behavior | Matching current-main test node | Existing evidence | Coverage | Required remediation |
|---|---|---|---|---|---|---|
| SYN-BD01-N01 | Compromise/revocation timestamp tie boundary | Reject evidence at prohibited cutoff boundary | No direct node identified | None identified | None | Add exact boundary test against trusted chronology |
| SYN-BD01-N02 | TSA corroboration quorum | Reject insufficient corroborating timestamp authorities | No direct node identified | None identified | None | Add quorum and insufficient-quorum tests |
| SYN-BD01-N03 | Uncorroborated timestamp | Do not accept unsupported timestamp as trusted evidence | No direct node identified | None identified | None | Add uncorroborated timestamp rejection test |
| SYN-BD01-N04 | Missing compromise start time | Fail closed when chronology cannot be established | No direct node identified | None identified | None | Add missing-start-time rejection test |
| SYN-BD01-P01 | Valid corroborated timestamp | Accept valid corroborated timestamp evidence | No direct node identified | None identified | None | Add valid positive control |
| SYN-BD01-P02 | Timestamp skew within allowed bound | Accept only within specified skew tolerance | No direct node identified | None identified | None | Add in-bound skew positive control |
| SYN-BD02-N01 | Duplicate JSON keys or duplicate paths | Reject ambiguous manifest representation | No direct node identified | None identified | None | Add duplicate-key and duplicate-path tests |
| SYN-BD02-N02 | Malformed/BOM/circular manifest input | Reject malformed or unsupported manifest bytes | No direct node identified | None identified | None | Add malformed, BOM and circular-reference tests |
| SYN-BD02-P01 | JCS canonical manifest | Canonicalize per RFC 8785 and reproduce expected digest | No direct node identified | Evidence-chain canonical JSON tests are adjacent, not JCS proof | Partial/indirect | Add RFC 8785 vectors and digest assertion |
| SYN-BD03-N01 | Required protected-file inventory incomplete | Reject missing or unlisted protected files | No direct node identified | Evidence-chain manifest consistency tests are adjacent | Partial/indirect | Add exact 13-file inventory enforcement |
| SYN-BD03-N02 | Symlink/path traversal | Reject symlink and traversal paths | No direct node identified | No matching dedicated test identified | None | Add traversal and symlink adversarial tests |
| SYN-BD03-N03 | One-byte evidence tampering | Detect content mismatch against trusted digest | No direct node identified | Audit-ledger tamper tests cover a different ledger | Partial/indirect | Add bundle-file tamper test and digest verification |
| SYN-BD03-P01 | Valid complete evidence bundle | Accept exact complete inventory with matching hashes | No direct node identified | No matching dedicated test identified | None | Add valid bundle positive control |
| SYN-BD04-N01 | Ed25519 domain separation/raw-byte confusion | Reject wrong signature domain or encoding | No direct node identified | No matching dedicated test identified | None | Add raw 57-byte versus ASCII-hex negative vectors |
| SYN-BD04-N02 | Invalid custodian key lifecycle state | Reject expired, suspended or revoked signing key | No direct node identified | Auth-expiry tests are unrelated to custodian signing keys | None | Add custodian lifecycle rejection matrix |
| SYN-BD04-P01 | Valid pinned active custodian key | Accept valid signature from authorized active key | No direct node identified | No matching dedicated test identified | None | Add valid Ed25519 signature positive control |
| SYN-BD05-N01 | Witness receipt schema mismatch | Reject missing, extra or mutated receipt fields | No direct node identified | No matching dedicated test identified | None | Add exact eight-field schema tests |
| SYN-BD05-N02 | Witness receipt revision/baseline mismatch | Reject receipt not bound to exact revision and baseline | No direct node identified | No matching dedicated test identified | None | Add revision and baseline substitution tests |
| SYN-BD05-P01 | Valid exact-schema witness receipt | Accept valid JCS receipt with required fingerprint | No direct node identified | No matching dedicated test identified | None | Add valid receipt positive control |
| SYN-BD06-N01 | Replay nonce reuse | Reject duplicate UUIDv4 nonce using persistent replay ledger | No direct node identified | No matching dedicated test identified | None | Add duplicate replay test across process/restart boundary |
| SYN-BD06-N02 | Receipt age/future-skew boundary | Reject expired or too-far-future witness receipt | No direct node identified | No matching dedicated test identified | None | Test 300000ms age and -5000ms future-skew boundaries |
| SYN-BD06-N03 | Revoked witness key | Reject receipt signed by revoked witness key | No direct node identified | No matching dedicated test identified | None | Add witness-key revocation rejection test |
| SYN-BD06-P01 | Fresh unique valid witness receipt | Accept fresh unique receipt from active witness | No direct node identified | No matching dedicated test identified | None | Add valid positive control and ledger persistence assertion |
| SYN-GOV-N01 | Compromise after freeze | Reopen/unfreeze affected governance state | No direct node identified | No matching dedicated test identified | None | Add post-freeze compromise transition test |
| SYN-GOV-N02 | Stale revision evidence | Prevent prior-revision evidence closing current finding | No direct node identified | No matching dedicated test identified | None | Add revision-binding closure rejection test |
| SYN-GOV-N03 | Interrupted execution | Preserve interrupted run; prohibit silent omission | No direct node identified | No matching dedicated test identified | None | Add interrupted-run append-only ledger test |
| SYN-GOV-N04 | Skipped lifecycle transition | Reject skipped or invalid governance state transition | No direct node identified | No matching dedicated test identified | None | Add transition graph negative tests |
| SYN-GOV-N05 | Self-approval or insufficient quorum | Reject self-approval and require independent quorum | No direct node identified | No matching dedicated test identified | None | Add actor-separation and two-reviewer quorum tests |
| SYN-GOV-N06 | Adverse evidence/dissent after closure | Reopen closed finding when adverse evidence or dissent appears | No direct node identified | No matching dedicated test identified | None | Add reopen-on-adverse-evidence and dissent tests |
| SYN-GOV-P01 | Complete valid governance batch | Accept complete valid batch with required lifecycle evidence | No direct node identified | No matching dedicated test identified | None | Add complete-batch positive control |
| SYN-GOV-P02 | Independent two-reviewer quorum | Accept closure only with two eligible independent reviewers | No direct node identified | No matching dedicated test identified | None | Add valid two-reviewer quorum positive control |
| SYN-GOV-P03 | Deterministic classification and append-only history | Preserve reproducible classification and immutable event history | No direct node identified | Audit-ledger hash-chain tests are adjacent, not governance proof | Partial/indirect | Add deterministic rerun and append-only governance ledger tests |

## Evidence reviewed

The following current-main test modules were inspected: `tests/test_evidence_chain_hardening.py`, `tests/test_audit_ledger.py`, `tests/test_security_hardening.py`, `tests/test_p0_evidence_integrity.py`, `tests/test_real_app_integration.py`, `tests/test_shadow_hardening.py`, `tests/test_policy_engine_hardening.py`, `tests/test_rate_limiter_redis_integration.py`, `tests/test_logistics_guard_hardening.py`, and `tests/test_a1d_release_hold_regressions.py`.

Related existing tests include evidence-chain tamper/concurrency/source-manifest checks, audit-ledger hash-chain checks, auth expiry/rate-limit checks, and shadow fail-closed checks. These do not establish the specialized timestamp, JCS manifest, protected bundle, Ed25519 custodian, witness receipt, replay-ledger, or governance lifecycle requirements above.

## Execution and review register

- Test cases specified: 32
- Directly mapped test nodes: 0 identified in inspected modules
- Executed by this crosswalk: 0
- Independently verified: 0
- Closed: 0
- Release status: HOLD

## Next implementation sequence

1. Locate the authoritative implementation modules and reconcile the specification's old baseline with current main.
2. Add tests in isolated, domain-specific modules before changing implementation.
3. Implement only against failing tests, preserving current public API contracts unless a documented change is approved.
4. Run focused tests, full suite, coverage, and security scans; retain raw logs and commit identifiers.
5. Request independent methodology and adversarial review before any merge decision.

This artifact does not authorize a merge, production deployment, secret rotation, or security sign-off.

## Remediation progress — signed evaluator receipt foundation

The following isolated changes have been committed on `remediation/issue-71-32-case-crosswalk`:

- `app/signed_receipts.py`: Ed25519 receipt verification, RFC 8785 JCS body serialization, externally provisioned trust-bundle lookup, issuer/evaluator/key identity binding, tenant scope, key validity at issuance, current revocation check, evidence digest binding, UUIDv4 nonce validation, and optional persistent SQLite replay ledger.
- `requirements.txt`: declares maintained `cryptography` and `rfc8785` dependencies.
- `tests/test_signed_receipts.py`: eight focused tests authored for valid verification, tenant-scope rejection, wrong trust key, revocation, expiry at issuance, persistent replay, unknown receipt fields, and historical receipt verification after key expiry.

**Important limitations and current evidence state:**

- These tests have been authored but have **not yet been executed**. No test is counted as passed.
- The verifier is currently a standalone module; evidence-ingestion integration and offline export verification are not yet implemented.
- The trust bundle is supplied by the caller of the verifier and must itself be provisioned through an authorized, integrity-protected channel. This module does not implement trust-bundle administration or key enrollment.
- Replay protection is only as durable and globally authoritative as the configured SQLite ledger. Independent offline verifiers do not share replay state automatically.
- A valid signature proves signing-key attribution to the signed statement, not actual artifact execution, workload integrity, evaluator correctness, or claim truth.
- The 32 architecture cases remain open until each case has an implemented control, a directly mapped test, an executed result, and independent review.

**Current disposition:** implementation foundation committed; integration, execution, remaining BD/GOV cases, independent review, and release authorization remain pending. Production remains untouched.

## PR #72 signed-receipt verifier hardening addendum

**Implementation branch:** `fix/issue-71-signed-receipt-hardening`  
**Scope:** Standalone signed-evaluator-receipt verification only.  
**Status:** Code changes proposed; execution evidence is pending CI and independent review.

The verifier hardening adds the following controls:

- Exact integer schema-version validation (booleans are rejected).
- Bounded serialized input before JSON parsing, duplicate-key rejection, UTF-8/BOM handling, and bounded object depth/node/string counts before canonicalization.
- Strict canonical unpadded Base64URL decoding for Ed25519 public keys and signatures.
- Exact trust-bundle and trust-key schemas, bounded trust-key count, tenant-scope validation, and validity-interval checks.
- UTF-8 byte comparisons for string evidence bindings, with controlled rejection of non-string values.
- Timestamp comparisons at full precision and timezone-aware verification clocks.
- Persistent SQLite nonce uniqueness, with empty and in-memory replay-store paths rejected.
- Explicit revocation policy: a currently revoked key is rejected for all receipts; a receipt dated at or after its revocation time is also rejected. Historical acceptance after key expiry remains possible, but `issued_at` is a signer assertion and is not an independently trusted timestamp.
- Explicit assurance output: signature attribution is verified; execution and claim truth are not.

### Test evidence boundary

The expanded focused test module exercises these verifier-specific controls. It does **not** close the 32 architecture cases. In particular, the verifier does not implement trusted timestamp authority quorum, evidence-bundle inventory enforcement, witness-receipt lifecycle, governance state transitions, independent reviewer quorum, or shared replay state across independent hosts.

Do not mark any architecture case as passed solely because this verifier module or its focused tests pass. Require the corresponding case-specific test execution and retained CI evidence.

### Release gate

This branch is a remediation proposal. Merge, deployment, integration into evidence ingestion/export, trust-bundle provisioning, and security sign-off remain separate approval gates.
