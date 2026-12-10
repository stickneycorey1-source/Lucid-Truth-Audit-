# Security Review — 2026-12-10

**Repository:** stickneycorey1-source/Lucid-Truth-Audit-  
**Reviewed main commit:** c14aebeeb1d352ae6011d069395e60c8e351542d  
**Change focus:** PR #65 — HMAC audit verification across key rotation  
**Review type:** Static source/diff review with CI evidence; no production writes or active penetration testing.

## Scope reviewed

- PR #65 merged diff and surrounding HMAC implementation.
- lta/hmac_audit.py: HMAC event append, chain verification, checkpoint signing and verification.
- lta/config.py: active key and historical keyring parsing/validation.
- tests/test_hmac_audit_merge.py: rotation, checkpoint, unrelated-key, and short-key regression tests.
- .github/workflows/turso-staging-validation.yml: secret-presence preflight, read-only connectivity checks, integrity gate, and append-producing validation order.
- Main-commit GitHub Actions results for c14aebe.

This is a scoped review of the key-rotation change, not an exhaustive review of every route, dependency, deployment setting, or historical commit.

## Findings

### F-01 — Production deployment configuration drift

**Classification:** Operational security and durability risk; not a confirmed code vulnerability  
**Priority:** High until reconciled  
**Confidence:** High — based on current Render service metadata and repository blueprint.

**Evidence**
- Render reports the production service on the Python runtime, Free plan, and one instance.
- The repository render.yaml describes a Docker service, Starter plan, and a persistent disk mounted at /var/data.
- The Render service metadata inspected in this review did not establish that the blueprint's disk is attached to the live service.

**Impact**
The actual persistence, resource, and deployment behavior may differ from the checked-in blueprint. If the application writes its SQLite databases to storage that is not persistent across deploys or restarts, audit history could be lost. The available evidence does not establish that loss has occurred; it establishes that the intended persistence configuration is not proven active.

**Recommended action**
Reconcile render.yaml with the actual production service. Confirm the mounted disk and mount path, effective database paths, storage backend, backups, and a tested restore. Record the deployed configuration without exposing secret values.

### F-02 — Production historical HMAC integrity not independently established by CI

**Classification:** Verification gap  
**Priority:** High before making a production audit-integrity assurance claim  
**Confidence:** High.

**Evidence**
- PR #65 adds historical keyring verification and focused regression tests.
- The six push-triggered workflows for c14aebe passed.
- The manual Turso staging run visible before the merge failed on an earlier commit.
- No successful manual staging validation run on c14aebe was found in the reviewed evidence.
- A readiness ping establishes backend connectivity, not full HMAC chain verification.

**Impact**
Passing unit/CI tests demonstrates the tested key-rotation behavior but does not prove that all production HMAC records and retained checkpoints verify under the exact effective production keyring.

**Recommended action**
Using an approved read-only production verification path, verify the complete historical HMAC chain and retained checkpoints with the configured active and prior keys. Do not append test events, rotate keys, reset records, or rewrite historical MACs as part of this verification.

## Reviewed control behavior

The reviewed source implements the following intended rotation model:

1. The active HMAC key is used to sign new events and checkpoints.
2. The configured prior-key list is used for verification of historical event MACs and checkpoint signatures.
3. Each event must pass HMAC comparison against one configured verification key, and the event sequence/previous-MAC link must remain continuous.
4. Checkpoint verification checks the checkpoint signature, tenant binding, referenced event, and chain through the checkpoint event.
5. Historical key material is validated for minimum length; the configured prior-key list is bounded to 10 entries.
6. The staging workflow checks required secret presence and performs read-only database connection checks before invoking append-producing validation.

The focused regression tests cover a prior-key event, a pre-rotation checkpoint, a wrong-key negative case, a post-rotation event, and short-key rejection.

## Supported vulnerability findings

**No supported security vulnerability was established in the reviewed PR #65 key-rotation scope.**

This is not a statement that the entire repository or production deployment is secure. The two findings above are operational/assurance gaps, not confirmed exploitable code vulnerabilities.

## Validation evidence

Six push-triggered workflows completed successfully for commit c14aebe on 2026-12-10:

- [Main CI](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200762)
- [Pytest](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200671)
- [Security suite](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200821)
- [Coverage](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200702)
- [CodeQL](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200698)
- [GitHub Pages](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200722)

CI success is evidence for the configured workflow selections only. No independent penetration test, production historical-chain verification, backup restore, multi-instance test, or outage/recovery drill was performed as part of this review.

## Review conclusion

**Status: Share with caveats.** The PR #65 key-rotation implementation has focused regression coverage and all six main push workflows passed. Do not claim production historical HMAC integrity, Turso activation, persistent-disk durability, multi-instance safety, or backup recoverability until the outstanding operational checks are completed.
