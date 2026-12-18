# Deployment guide

## Supported deployment path

The repository includes a Render blueprint (render.yaml) that installs requirements.txt, starts uvicorn lta.app:app, and uses /healthz as the service health check.

The blueprint is a template. Actual production environment variables, secret values, service plan, domains, databases, and access controls are configured in Render and are not fully represented in source control.

## Local setup

~~~bash
git clone https://github.com/stickneycorey1-source/Lucid-Truth-Audit-.git
cd Lucid-Truth-Audit-
python -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
pip install -r requirements.txt
uvicorn lta.app:app --host 127.0.0.1 --port 8000
~~~

## Required configuration review

Before deployment, inspect lta/config.py, lta/app.py, and render.yaml for the current environment variable contract. At minimum, review:

- Tenant configuration and API-key hashing/pepper requirements.
- Primary audit database URL and scoped authentication token.
- HMAC audit database URL/token and HMAC key.
- Redis/shared rate-limiter configuration if shared limits are required.
- Provider selection and provider credentials.
- CORS origins and public route exposure.
- Logging, retention, backup, and monitoring settings.

Never copy production secret values into documentation, source control, CI output, or chat.

## Release deployment sequence

1. Create a focused branch from the current main.
2. Make the smallest coherent change and add/update tests.
3. Run unit, integration, dependency, and security checks.
4. Open a pull request and obtain required independent review.
5. Confirm required checks pass against the exact PR head.
6. Merge using the repository's protected workflow.
7. Confirm Render built and deployed the exact merge commit.
8. Verify /healthz, /readyz, and /version.
9. Inspect startup and runtime logs for errors.
10. Record the commit, deployment identifier, timestamps, and evidence.

Do not manually trigger a second deployment when automatic deployment from main is enabled unless the deployment owner explicitly directs it.

## Rollback

Use the hosting platform's approved rollback process only after identifying the last known-good commit and assessing database/schema compatibility. A code rollback does not automatically reverse database writes, key rotations, or external provider effects. Preserve evidence and follow the incident process in [OPERATIONS.md](OPERATIONS.md).
