# Security Policy

## Supported release and deployed build

The latest published GitHub release is [v2.4.0](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.0). The current main branch contains application version 2.4.1 and is deployed from commit c14aebeeb1d352ae6011d069395e60c8e351542d (Render deployment dep-dcd5mv3m8hqs73e0ap00, status live as observed 2026-12-10). The deployed build and published release tag are distinct; this policy does not claim a v2.4.1 release tag exists.

Security fixes should be taken from the maintained main branch or the latest published release containing the fix. Older releases may not contain current fixes. No contractual security-response SLA is published.

## Report a vulnerability privately

Do not publish exploit details, credentials, or unpatched vulnerability information in public issues or discussions.

Submit a private report through [GitHub Security Advisories](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/advisories/new). Include, where possible:

- Affected release, commit, endpoint, and deployment type.
- Reproduction steps and a minimal sanitized proof of concept.
- Expected and observed behavior.
- Security impact and any relevant logs with secrets and personal data removed.

Do not include live API keys, HMAC keys, provider credentials, personal data, or production customer records. If the advisory feature is unavailable, use the repository maintainer contact path on GitHub without posting technical exploit details publicly.

## Security controls represented in the current code

The current source includes controls such as:

- API-key tenant authentication and administrator authorization.
- Versioned HMAC-SHA-256 verification for tenant and shadow-ingest API keys, using a dedicated persistent pepper, fail-closed pepper validation, and constant-time digest comparison.
- Request-model validation, request-size limits, and rate limiting.
- Unicode normalization and policy checks for configured prompt-injection/evasion patterns.
- Configurable sensitive-data redaction and output checks.
- Upstream URL validation and sanitization of selected provider error details.
- Defensive response headers and request identifiers.
- SQLite/Turso-capable SHA-256 audit-chain records and chain verification.
- Version-2 provenance JSON digest binding in audit entry hashing.
- Optional HMAC audit events and checkpoints with a minimum 32-byte active key.
- HMAC key rotation: the active key signs new events; up to 10 configured prior keys can verify retained events and checkpoints.
- Tenant-scoped governance data with immutable requirement records and append-only assessment history.

These are implementation features, not a claim that every deployment is secure against every attacker. Configuration, dependency versions, hosting controls, secrets, network boundaries, and operator practices materially affect security.

## Retention and data handling

Do not describe the entire service as zero-retention. The shadow-ingestion route hashes the submitted prompt and passes the digest—not the raw prompt—to the audit ledger. Other request paths, upstream providers, application logs, reverse proxies, observability systems, hosting platforms, backups, and client applications have separate data-handling behavior and retention policies.

The audit ledger stores structured records and cryptographic digests. A digest is not anonymization and may remain linkable to a source record or request. Treat audit metadata, tenant identifiers, redaction labels, timestamps, and exported records as potentially sensitive.

## Production security checklist

Before production use:

1. Define data classification, purpose, lawful basis, and retention periods.
2. Configure provider, proxy, application, tracing, and hosting log retention.
3. Store API keys, LTA_API_KEY_PEPPER, AUDIT_HMAC_KEY, AUDIT_HMAC_PREVIOUS_KEYS, and database tokens in a managed secret store. Never commit or disclose secret values.
4. Keep the API-key pepper stable across instances; rotating or losing it requires tenant-key re-provisioning.
5. During HMAC rotation, set the new signing key as AUDIT_HMAC_KEY and retain all required historical keys in AUDIT_HMAC_PREVIOUS_KEYS. Do not remove a prior key until its historical records and externally retained checkpoints no longer depend on it.
6. Use TLS and restrict network access to administrative endpoints.
7. Confirm the live storage backend and persistent disk independently of render.yaml.
8. Protect database files and backups; test restoration and schema migrations.
9. Verify shared rate-limiter configuration and failure behavior if multiple instances are used.
10. Review dependencies, GitHub Actions permissions, and release artifacts for each deployment.
11. Test incident response, key rotation, and recovery using isolated staging resources.

## Known scope limitations

- A successful hash-chain check does not prove factual truth, source authority, completeness, or legal sufficiency.
- Hash-chain verification does not prevent a privileged operator or infrastructure attacker from changing both data and verification context.
- HMAC checkpoint strength depends on secret-key protection and independent checkpoint retention.
- API-key principal identifiers are not verified natural-person identities and do not provide enterprise SSO.
- Policy checks are heuristic/configuration-dependent controls and cannot guarantee detection of every prompt injection, secret, or unsafe output.
- The governance dashboard is read-only; authenticated API routes include administrative mutation operations.
- Production Turso activation, multi-instance append consistency, controlled outage/recovery, and backup restoration must be verified independently before claiming those properties.
- LTA does not provide legal advice, EU AI Act conformity assessment, certification, or a compliance guarantee.

## Security contact and disclosure

Use the private [GitHub Security Advisories](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/advisories/new) channel. Please allow maintainers a reasonable opportunity to validate and address a report before coordinated public disclosure. No response-time or remediation-time commitment is promised by this policy.
