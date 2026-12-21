# Operations runbook

## Service endpoints

- Health: https://api.truvell.live/healthz
- Readiness: https://api.truvell.live/readyz
- Version: https://api.truvell.live/version

## Routine checks

1. Confirm the deployment is live on the intended commit.
2. Check /healthz for application health and loaded policy count.
3. Check /readyz for database, ledger, HMAC audit, and rate-limiter status.
4. Check /version for the deployed commit and environment.
5. Review startup and application logs for repeated errors, restarts, authentication failures, provider failures, and dependency timeouts.
6. Compare observed behavior with the release validation record.

A healthy liveness endpoint alone does not establish dependency readiness. A ready response is a point-in-time check, not an availability SLA.

## Readiness failure triage

- **database not ready:** inspect database connectivity, token scope/expiry, and service availability.
- **ledger not ready:** inspect audit database availability, schema state, and append/verify errors.
- **HMAC audit not ready:** inspect the dedicated HMAC store and key configuration without exposing key material.
- **rate limiter not ready:** inspect Redis/shared backend connectivity and configured fail-closed behavior.
- **policies not loaded:** inspect policy-pack files, parsing errors, and deployment artifact contents.
- **pre-execution audit write failures (`503` / `audit.pre_execution_unavailable`):** the gateway failed closed before upstream provider execution because the durable `EXECUTE_PENDING` intent record could not be appended; inspect `/readyz` ledger/database status, audit database connectivity, write permissions/quota, schema state, and append errors in application logs.

Do not disable a failed security dependency simply to force a green readiness result.

## Incident handling

1. Capture UTC timestamp, deployment ID, commit SHA, affected endpoint, and sanitized error details.
2. Identify affected tenants and distinguish authentication, policy, provider, audit, and infrastructure failures.
3. Preserve evidence before restarting or rolling back.
4. Do not expose credentials or personal data in logs or incident notes.
5. Use the approved credential rotation, rollback, and notification procedures.
6. Re-run relevant tests and readiness checks after remediation.

## Release evidence checklist

- [ ] Required CI checks passed on the exact PR head.
- [ ] Independent review approval recorded.
- [ ] Merge commit recorded.
- [ ] Render build succeeded.
- [ ] Render deployment is live on the merge commit.
- [ ] /healthz returns success.
- [ ] /readyz reports required dependencies healthy.
- [ ] /version matches the merge commit and intended release.
- [ ] Runtime logs reviewed.
- [ ] Release notes and evidence record updated.
