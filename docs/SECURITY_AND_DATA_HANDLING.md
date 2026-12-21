# Security and data handling

## Security controls

The codebase includes controls for tenant authentication and role separation, request-size validation, Unicode canonicalization, prompt-injection checks, policy-pack evaluation, supported sensitive-data detection/redaction, provider mediation, audit recording, and integrity verification.

These controls are defense in depth. They do not guarantee detection of every attack, correct classification of every sensitive datum, or compliance with a legal framework.

### Pre-execution audit gate and startup validation (PR #84)

- **Pre-execution durable audit intent gate:** Before invoking an upstream provider, the gateway appends a durable `EXECUTE_PENDING` intent record. If the audit write fails, the request fails closed with HTTP `503` / `audit.pre_execution_unavailable` and upstream provider execution is prevented.
- **Stricter startup validation:** Startup rejects missing, malformed, empty, duplicate, or unconfigured policy packs as well as duplicate tenant credentials.

## Threat assumptions

Treat the following as untrusted:

- User prompts and conversation history.
- Caller-supplied metadata and request identifiers.
- Model-provider responses and tool output.
- Retrieved documents and external content.
- Shadow events and externally supplied audit metadata.
- Build artifacts, dependencies, and deployment configuration until verified.

## Credential handling

- Keep API keys, HMAC keys, database tokens, and peppers out of source control.
- Store secrets in a managed secret manager with least-privilege access.
- Separate administrative, client, and shadow credentials.
- Never log credentials or include them in support tickets.
- Rotate credentials with a documented rollback and incident plan.

## Data lifecycle

Audit integrity and data minimization are distinct properties. A digest can support integrity checks but may still be linkable or sensitive in context. Hashing is not automatically anonymization.

Before making a retention or privacy commitment, map all copies and processing locations: application memory, application logs, provider requests, hosting logs, metrics, traces, error reporting, backups, exports, and support systems. Verify contractual and technical settings for each service.

Do not send real personal, health, financial, driver, or customer data to development or evaluation systems without an approved data-protection review and authorization.

## Incident handling

1. Preserve relevant logs and commit/deployment identifiers.
2. Contain affected credentials or routes using the approved operational procedure.
3. Determine affected tenants, data classes, providers, and time window.
4. Assess whether audit evidence remains trustworthy and available.
5. Notify the designated security and privacy contacts under applicable policy and law.
6. Record remediation, validation, and lessons learned.

See [SECURITY.md](../SECURITY.md) for reporting instructions.
