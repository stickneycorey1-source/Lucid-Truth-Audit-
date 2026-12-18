# Truvell Security Policy

**Security contact:** security@truvell.live  
**Product:** Truvell  
**Engineering project:** Lucid-Truth-Audit (LTA)

## Reporting a vulnerability

Please report suspected vulnerabilities privately to **security@truvell.live**. Include:

- A concise description and affected component/version.
- Reproduction steps and the minimum proof of concept needed to demonstrate impact.
- Relevant request/response details with credentials, tokens, personal data, and customer information removed.
- Any known mitigations or scope limitations.

Do not publish an exploitable proof of concept before coordinating disclosure. Do not include production secrets or real personal/regulated data in reports.

We will acknowledge reports as soon as reasonably practical, triage severity and scope, and coordinate remediation and disclosure with the reporter. No fixed response-time SLA is promised by this policy.

## Security design

The application includes tenant-aware API-key authentication, role-separated access paths, bounded request validation, input canonicalization, policy evaluation, sensitive-data detection/redaction, audit recording, and audit-integrity verification facilities. These controls must be evaluated against the exact release, tenant configuration, dependencies, and deployment.

The current gateway includes Unicode normalization and handling for selected invisible/bidirectional controls and homoglyphs as part of prompt-injection canonicalization. This is a defense-in-depth control, not a guarantee that all prompt injection or adversarial content will be detected.

## Secrets and access

- Never commit API keys, provider credentials, HMAC keys, database tokens, or peppers.
- Store secrets in a managed secret store and restrict access by operational role.
- Use separate credentials for administrative, client, and shadow roles.
- Rotate credentials only through a documented, approved process with a recovery plan.
- Treat logs, audit exports, CI artifacts, and issue attachments as potentially sensitive.

## Audit and retention boundaries

The audit subsystem is designed to record structured event and decision evidence and to support integrity checks. Do not interpret hash chaining or HMAC authentication as proof that an event was factually correct or complete.

A claim that prompts or personal data are never persisted must be validated across the entire data path, including the application, provider, hosting platform, reverse proxy, monitoring, error reporting, backups, and support systems. This repository does not make a blanket zero-retention guarantee for every integration or deployment.

## Compliance boundaries

References to EU AI Act, GDPR, HIPAA, PCI DSS, NIST AI RMF, ISO/IEC 42001, OWASP, or FMCSA are technical context only. They are not legal advice, an independent audit, a certification, or an attestation of compliance.

No SOC 2, ISO, HIPAA, PCI, or EU AI Act certification/attestation is claimed by this repository.

## Supported versions

Security fixes are prioritized for the current supported production release. Older releases may require an upgrade before a fix can be provided. See [CHANGELOG.md](CHANGELOG.md) and the [release history](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/releases).
