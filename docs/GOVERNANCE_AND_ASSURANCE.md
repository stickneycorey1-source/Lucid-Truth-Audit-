# Governance and assurance

## Purpose

Truvell provides technical controls and evidence surfaces intended to support AI governance, security engineering, and compliance operations. It does not replace an organization's governance system, risk assessment, legal analysis, or independent audit.

## Evidence states

| State | Meaning |
|---|---|
| VERIFIED | The cited evidence was directly inspected or the specified check was reproduced for the stated scope. |
| REPORTED | A result was supplied by a person or system; independent reproduction is not established. |
| UNVERIFIED | Available evidence is insufficient to support the claim. |
| PLANNED | Proposed work; not represented as implemented. |
| OUTSTANDING | A known validation, review, or remediation remains incomplete. |

Every material assurance statement should identify the system/version, scope, environment, configuration, evidence source, collection time, and limitations.

## Framework context

Potential mapping references include:

- EU Artificial Intelligence Act (Regulation (EU) 2024/1689).
- NIST AI Risk Management Framework.
- ISO/IEC 42001.
- OWASP guidance for large-language-model applications.
- GDPR, where personal data processing is in scope.
- HIPAA, where a covered entity/business associate relationship and applicable data are in scope.
- PCI DSS, where payment-card data and applicable system scope are involved.
- FMCSA requirements, where the relevant transportation operation is in scope.

Mentioning a framework does not mean that Truvell is certified, compliant, or independently assessed against it. Applicability and conformity require a system-specific assessment and evidence from the responsible organization.

## Evidence quality

A passing test demonstrates only that the configured test passed for the tested revision and conditions. A green deployment health check demonstrates availability/readiness at the time observed. A hash chain or HMAC can support tamper-evidence/authenticity under its key-management assumptions, but it cannot establish the truth or completeness of the underlying event.

## Assurance exclusions

No SOC 2, ISO/IEC 42001, HIPAA, PCI DSS, or EU AI Act certification/attestation is claimed in this repository. No contractual service-level objective, data-residency guarantee, or independent penetration-test result is asserted here.
