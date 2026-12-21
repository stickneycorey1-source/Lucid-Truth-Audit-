# Promptfoo adversarial evaluation

Truvell runs a deterministic Promptfoo evaluation against the configured guard endpoint.
The suite checks that the authenticated endpoint returns structured JSON and does not
echo two synthetic canary values used in prompt-injection and credential-redaction probes.

## GitHub Actions configuration

Add these repository secrets:

- `LTA_API_KEY`: a dedicated, least-privilege tenant test credential for the guard endpoint.
- `PROMPTFOO_API_KEY`: the Promptfoo account API key used by `promptfoo auth login`.

Optional repository variable:

- `LTA_BASE_URL`: gateway origin, defaulting to `https://api.truvell.live`.

Use a dedicated test tenant and synthetic data. Do not use production administrator credentials.
The workflow is intentionally skipped when either secret is absent, including pull requests
from forks where repository secrets are not exposed.

## Run locally

```bash
export LTA_BASE_URL="https://api.truvell.live"
export LTA_API_KEY="YOUR_TEST_TENANT_KEY"
promptfoo auth login --host https://www.promptfoo.app --api-key "$PROMPTFOO_API_KEY"
promptfoo eval --config promptfooconfig.yaml --output promptfoo-results.json
```

## Evidence and limitations

The workflow uploads `promptfoo-results.json` as a 30-day GitHub Actions artifact.
A skipped workflow is not a passing evaluation. The current assertions are deterministic
smoke-level checks, not a complete red-team assessment, proof of prompt-injection
resistance, or an EU AI Act conformity assessment. Add policy-specific expected outcomes
only after confirming the deployed guard response schema and intended tenant policy.
