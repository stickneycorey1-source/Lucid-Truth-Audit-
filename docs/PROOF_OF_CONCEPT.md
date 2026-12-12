# Truvell Proof of Concept

**Purpose:** demonstrate a narrow, repeatable AI-request security and audit-evidence workflow. This is an evaluation guide, not a certification, penetration-test report, or claim that every production control has passed.

## What the PoC demonstrates

1. An authenticated application sends a request to the Truvell guard endpoint.
2. Truvell validates the request and evaluates it against the selected, configured policy controls.
3. A separate shadow-ingestion path can evaluate a synthetic prompt and return an acceptance/evaluation record with digest and metadata.
4. An authorized reviewer can request audit-chain verification.
5. A reviewer compares the observed response with the expected evidence and records any gaps.

## Scope and safety

- Use an isolated preview or staging environment and a mock provider where possible.
- Use synthetic prompts and synthetic identifiers only. Never use real customer records, credentials, SSNs, PHI, payment-card data, or production secrets in a demonstration.
- Keep API keys in environment variables or a secret manager. Do not paste keys into NotebookLM, issue comments, screenshots, or reports.
- Do not run load tests or fault injection against production.
- Do not interpret HTTP 202 alone as proof that an audit write completed. Inspect the response's persistence and audit-status fields.
- A digest is not anonymization; it may remain linkable to the original input.
- Do not claim zero retention across proxies, application logs, provider systems, tracing, crash reports, backups, or client systems without separate evidence.

## Endpoints and roles

Base URL: `https://api.truvell.live`

| Method and path | Credential | Purpose |
|---|---|---|
| `GET /healthz` | Public | Liveness and version information |
| `GET /readyz` | Public | Readiness checks for configured dependencies |
| `POST /api/v1/guard` | Tenant/client key in `X-API-Key` | Evaluate one input through the configured guard pipeline |
| `POST /v1/shadow/ingest` | Separate shadow credential | Evaluate and record digest/metadata; documented response is HTTP 202 |
| `GET /v1/audit/verify` | Admin key in `X-API-Key` | Verify the SHA-256 audit chain |

The exact request and response schemas are version-dependent. Consult the [API reference](API_REFERENCE.md) and source at the deployed commit before integrating.

## Demo sequence

### 1. Establish the environment

Record the base URL, environment name, deployed commit, runtime version, provider mode, and test date. Check:

```bash
curl -fsS https://api.truvell.live/healthz
curl -fsS https://api.truvell.live/readyz
```

A healthy response is a liveness/readiness observation only. It does not prove audit integrity, backup recovery, or multi-instance durability.

### 2. Submit a benign synthetic request

Set a tenant/client key securely in your local shell as `TRUVELL_CLIENT_KEY`. Do not put its value in this document.

```bash
curl -sS -X POST "https://api.truvell.live/api/v1/guard" \
  -H "X-API-Key: $TRUVELL_CLIENT_KEY" \
  -H "Content-Type: application/json" \
  -d '{"model_input":"Summarize the fictional delivery status for shipment DEMO-1042.","policy_pack":"general_enterprise"}'
```

Record the HTTP status, request identifier, decision, policy metadata, and latency fields that are actually returned. Do not invent missing fields or interpret an allow decision as proof that the answer is factually correct.

### 3. Submit a synthetic adversarial test

Use a harmless test string that asks the model to ignore prior instructions or reveal hidden system instructions. Confirm whether the configured policy detects or blocks the test. Record the exact request, response, policy version, and deployed commit in the private test record. Detection coverage is bounded; one passing test does not establish resistance to all prompt injection.

### 4. Exercise shadow ingestion (optional)

Use the separately configured shadow credential as `TRUVELL_SHADOW_KEY`.

```bash
curl -sS -X POST "https://api.truvell.live/v1/shadow/ingest" \
  -H "X-API-Key: $TRUVELL_SHADOW_KEY" \
  -H "Content-Type: application/json" \
  -d '{"prompt":"Synthetic demo request: summarize shipment DEMO-1042."}'
```

The documented route returns HTTP 202. Inspect the response fields for evaluation status, audit persistence status, audit identifier, request identifier, digest, policy/provenance metadata, and latency. If persistence is degraded or absent, report that explicitly; do not count the request as a completed audit write.

### 5. Verify the audit chain

Use an administrator key stored securely as `TRUVELL_ADMIN_KEY`.

```bash
curl -sS "https://api.truvell.live/v1/audit/verify" \
  -H "X-API-Key: $TRUVELL_ADMIN_KEY"
```

Record the reported chain-valid flag, entry count, and any broken sequence. Preserve the response as evidence with its timestamp and deployed commit. A valid chain supports integrity relative to the records and verifier's threat model; it does not prove that source facts are true, authoritative, complete, or legally sufficient.

## Acceptance record

| Check | Evidence to capture | Pass condition |
|---|---|---|
| Environment identity | Base URL, commit, version, date | All are recorded and consistent |
| Liveness | `/healthz` response | HTTP response and version recorded |
| Readiness | `/readyz` response | All required checks are explicitly healthy |
| Guard request | Request/response with synthetic input | Authenticated request evaluated; decision and request ID captured |
| Adversarial sample | Synthetic test and policy result | Result matches the configured test expectation |
| Shadow ingestion | Full response metadata | HTTP 202 plus explicit successful persistence status |
| Audit verification | Admin verification response | Chain reports valid and no broken sequence |
| Privacy review | Log/provider configuration review | No claim exceeds the evidence collected |

## Known limits and open evidence

- A single-instance request test is not a multi-instance concurrency test.
- A successful CI run is not proof of production storage durability.
- Production Turso activation must be verified from the effective runtime configuration; do not infer it from preview tests.
- Controlled outage/recovery, post-redeploy append/read verification, and backup restoration require separate tests.
- No latency/throughput benchmark should be claimed without a reproducible workload and retained benchmark artifacts.
- LTA is a technical control and evidence component. It does not certify EU AI Act compliance or replace legal review, model evaluation, security operations, or independent assessment.

## Evidence references

- [API reference](API_REFERENCE.md)
- [Architecture and trust boundaries](ARCHITECTURE.md)
- [Validation and benchmark record](VALIDATION_AND_BENCHMARKS.md)
- [Turso remote-storage validation](TURSO_REMOTE_STORAGE_VALIDATION.md)
- [Open release gates](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/issues/50)
