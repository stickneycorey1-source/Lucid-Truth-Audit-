# Security Policy

## Supported release

The latest published release is [v2.4.0](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases/tag/v2.4.0). Security fixes should be applied from the current maintained branch/release. Older releases may not contain current fixes. This project does not publish a contractual security-response SLA.

## Report a vulnerability privately

Do not publish exploit details, credentials, or unpatched vulnerability information in public issues or discussions.

Submit a private report through [GitHub Security Advisories](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/advisories/new). Include, where possible:

- Affected release, commit, endpoint, and deployment type.
- Reproduction steps and a minimal sanitized proof of concept.
- Expected and observed behavior.
- Security impact and any relevant logs with secrets and personal data removed.

Do not include live API keys, HMAC keys, provider credentials, personal data, or production customer records. If the advisory feature is unavailable, use the repository's maintainer contact path on GitHub without posting technical exploit details publicly.

## Security controls represented in the current code

The project implements controls including:

- API-key tenant authentication and administrator authorization.
- Versioned HMAC-SHA-256 verification for tenant and shadow-ingest API keys, using a dedicated persistent pepper, fail-closed pepper validation, and constant-time digest comparison.
- Request-model validation, request-size limits, and rate limiting.
- Unicode normalization and policy checks for configured prompt-injection/evasion patterns.
- Configurable sensitive-data redaction and output checks.
- Upstream URL validation and sanitization of selected provider error details.
- Defensive response headers and request identifiers.
- SQLite- or Turso-backed SHA-256 audit-chain records and chain verification.
- Provenance JSON digest binding in version-2 audit entry hashing.
- Optional HMAC audit events/checkpoints when an HMAC key of sufficient length is configured.
- Tenant-scoped governance data with immutable requirement records and append-only assessment history.

These are implementation features, not a claim that every deployment is secure against every attacker. Configuration, dependency versions, hosting controls, secrets, network boundaries, and operator practices materially affect security.

## Retention and data handling

Do not describe the entire service as zero-retention. The shadow-ingestion route hashes the submitted prompt and passes the digest—not the raw prompt—to the audit ledger. Other request paths, upstream providers, application logs, reverse proxies, observability systems, hosting platforms, backups, and client applications have separate data-handling behavior and retention policies.

The audit ledger stores structured records and cryptographic digests in SQLite. A digest is not anonymization and may remain linkable to a source record or request. Treat audit metadata, tenant identifiers, redaction labels, timestamps, and exported records as potentially sensitive.

Before production use:

1. Define data classification, purpose, lawful basis, and retention periods.
2. Configure provider, proxy, application, tracing, and hosting log retention.
3. Store API keys, `LTA_API_KEY_PEPPER` (minimum 32 UTF-8 bytes), and audit-HMAC secrets separately in a managed secret store. Keep the pepper stable across instances; rotating or losing it requires tenant-key re-provisioning.
4. Use TLS and restrict network access to administrative endpoints.
5. Protect SQLite files and backups with appropriate filesystem and platform controls.
6. Test backup restoration, schema migrations, incident response, and key rotation.
7. Review dependencies and GitHub Actions permissions for each release.

## Known scope limitations

- The audit ledger currently uses SQLite and rejects PostgreSQL connection URLs. Do not assume PostgreSQL support.
- Hash-chain verification detects certain forms of record alteration; it does not prevent a privileged operator or infrastructure attacker from changing both data and verification context.
- HMAC checkpoint strength depends on secret-key protection and independent retention of checkpoints.
- API-key principal identifiers are not verified natural-person identities and do not provide enterprise SSO.
- The governance dashboard is read-only; authenticated API routes include administrative mutation operations.
- Policy checks are heuristic/configuration-dependent controls and cannot guarantee detection of every prompt injection, secret, or unsafe output.
- LTA does not provide legal advice, EU AI Act conformity assessment, certification, or a compliance guarantee.

## Security contact and disclosure

Use the private [GitHub Security Advisories](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/security/advisories/new) channel. Please allow maintainers a reasonable opportunity to validate and address a report before coordinated public disclosure. No response-time or remediation-time commitment is promised by this policy.
