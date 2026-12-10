# Testing and CI

**Evidence snapshot:** 2026-12-10  
**Main commit:** c14aebeeb1d352ae6011d069395e60c8e351542d

## Local test commands

Use Python 3.11 or 3.12 and install requirements first.

~~~bash
python -m pip install -r requirements.txt
python -m pytest -q
~~~

Run the JavaScript simulator tests with Node.js 22:

~~~bash
node --test tests/simulator_engine.test.cjs tests/simulator_ui.test.cjs
~~~

Run static compilation and whitespace checks:

~~~bash
python -m compileall -q lta tests scripts
git diff --check
~~~

Run the dependency audit:

~~~bash
python -m pip_audit
~~~

The full local pytest command may exercise integration tests that require isolated environment configuration. Do not point destructive or append-producing validation at production databases. Use isolated test databases and staging secrets.

## GitHub Actions workflows

The README badges link to these workflow definitions:

| Workflow | Workflow file | Scope |
|---|---|---|
| Main CI | .github/workflows/ci.yml | Python 3.11, Node 22 simulator tests, pip-audit, configured pytest/coverage selection, Docker build, endpoint-gap tests, report artifacts |
| Pytest | .github/workflows/pytest.yml | Dedicated pytest run |
| Coverage | .github/workflows/ci_pytest.yml | Pytest and branch coverage |
| Security suite | .github/workflows/security-suite.yml | Focused API, redaction/hash, and gap test modules |
| CodeQL | .github/workflows/codeql.yml | Static code analysis |
| GitHub Pages | .github/workflows/jekyll-gh-pages.yml | Documentation site build/deploy |
| Turso staging validation | .github/workflows/turso-staging-validation.yml | Manually dispatched isolated database and HMAC checks |

The Turso staging workflow is manual and is not represented by the six push-triggered badges as having passed.

## Main commit evidence — 2026-12-10

All six push-triggered workflows completed successfully for c14aebeeb1d352ae6011d069395e60c8e351542d:

| Workflow | Run | Result |
|---|---:|---|
| Main CI | [48500200762](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200762) | Success |
| Pytest | [48500200671](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200671) | Success |
| Security suite | [48500200821](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200821) | Success |
| Coverage | [48500200702](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200702) | Success |
| CodeQL | [48500200698](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200698) | Success |
| GitHub Pages | [48500200722](https://github.com/stickneycorey1-source/Lucid-Truth-Audit-/actions/runs/48500200722) | Success |

The CI workflow's configured pytest selection excludes certain named legacy/gap modules from its primary coverage invocation and runs the endpoint-gap module separately. Review the workflow YAML and uploaded reports to understand the exact selected test set. Do not turn a green workflow into a claim that every test module or every production integration ran.

## HMAC rotation regression coverage

The current test suite includes explicit regression cases in tests/test_hmac_audit_merge.py for:
- Verification of historical events signed with the prior key.
- Verification of a checkpoint signed before rotation.
- Rejection of unrelated verification keys.
- Continued verification after a new event is signed with the active key.
- Rejection of historical verification keys shorter than the minimum length.
- Visibility of events appended by another ledger instance.

These tests establish the behavior they exercise in the test environment. They do not prove that the production database's complete historical chain has been verified after the deployed key configuration.

## Test safety rules

1. Use disposable SQLite files or isolated staging databases for append-producing tests.
2. Verify existing HMAC history before a staging validation appends test records.
3. Never run destructive tests against production.
4. Do not print, commit, or upload secret values in logs or artifacts.
5. Keep the primary audit store and HMAC event store separate.
6. Treat database connectivity and cryptographic chain verification as different checks.
7. Re-run the relevant workflow after any source or workflow change and inspect the exact commit SHA.

## What passing tests do not establish

- Production storage mode or persistence across redeploys.
- Multi-instance concurrency unless the test explicitly uses multiple application instances and the target backend.
- Backup restoration or disaster recovery.
- Full production HMAC historical integrity.
- Absence of vulnerabilities.
- Legal applicability, conformity, certification, or regulatory compliance.
- Latency, throughput, capacity, or performance characteristics.

See [VALIDATION_AND_BENCHMARKS.md](VALIDATION_AND_BENCHMARKS.md) for the evidence snapshot and outstanding operational gates.
