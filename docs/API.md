# API guide

## Base URLs

- Production: https://api.truvell.live
- Render service: https://lucid-truth-audit.onrender.com

## Core routes

The following routes are covered by the active application integration tests. This guide is not a substitute for a generated OpenAPI schema; production interactive OpenAPI is intentionally disabled.

| Method | Path | Description | Access |
|---|---|---|---|
| POST | /v1/chat/completions | Chat-completion gateway | Tenant-authenticated |
| POST | /api/v1/guard | Guard and inspection interface | Tenant-authenticated |
| POST | /v1/shadow/ingest | Shadow event ingestion | Shadow credential / configured role |
| GET | /v1/policies | Policy catalogue | Authenticated |
| GET | /v1/audit/verify | Verify audit chain | Admin |
| GET | /v1/audit/export | Export audit evidence | Admin |
| GET | /healthz | Health and runtime version | Public health endpoint |
| GET | /readyz | Dependency readiness | Public readiness endpoint |
| GET | /version | Commit and environment metadata | Public metadata endpoint |
| GET | /metrics | Service metrics | Admin |

## Authentication

The active gateway accepts tenant credentials through the configured API-key header and, where implemented, bearer authorization. The tenant configuration determines the role, policy pack, provider, and rate limit. Do not assume that one credential is valid for every route.

Use separate credentials for client, shadow, and admin access. Never put credentials in a URL, query string, source file, shell history, screenshot, or public issue.

## Example: health and readiness

~~~bash
curl -fsS https://api.truvell.live/healthz
curl -fsS https://api.truvell.live/readyz
curl -fsS https://api.truvell.live/version
~~~

## Example: chat completion

~~~bash
curl -X POST https://api.truvell.live/v1/chat/completions \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $LTA_API_KEY" \
  -d '{
    "model": "gpt-4o-mini",
    "messages": [{"role": "user", "content": "Summarize this synthetic test message."}]
  }'
~~~

Use synthetic test content only in examples. The request schema rejects unsupported extra fields; consult the deployed implementation for exact constraints and response structure.

## Example: guard

~~~bash
curl -X POST https://api.truvell.live/api/v1/guard \
  -H "Content-Type: application/json" \
  -H "X-API-Key: $LTA_API_KEY" \
  -d '{"model_input":"Review this synthetic test message."}'
~~~

## Errors and readiness

- Authentication failures should be treated as access-control outcomes.
- Policy blocks and validation errors are not equivalent to upstream provider failures.
- A readiness failure indicates that one or more required dependencies are not ready; inspect the JSON response and operational logs.
- Do not retry non-idempotent operations blindly.

## Compatibility

The gateway exposes an OpenAI-style chat-completion request shape, but it is not a claim of full compatibility with every OpenAI API feature or SDK behavior. Confirm supported fields, streaming behavior, model names, and error semantics against the target release before integrating.
