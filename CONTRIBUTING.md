# Contributing

Thank you for helping improve Truvell / Lucid-Truth-Audit.

## Before opening a pull request

- Search existing issues and pull requests.
- Describe the problem, affected component, and expected behavior.
- Identify security, privacy, compatibility, operational, and migration impacts.
- Keep changes focused and avoid unrelated refactors.
- Never include credentials, real personal data, customer prompts, or production exports.

## Required change evidence

For behavior changes, include tests that reproduce the original issue and verify the fix. Security-sensitive changes should include:

- Threat scenario and trust-boundary analysis.
- Before/after behavior and expected failure mode.
- Regression and negative tests.
- Configuration and deployment impact.
- Logging/data-retention impact.
- Rollback or mitigation plan.

## Validation

Run the relevant test suite locally:

~~~bash
pytest
~~~

Also run the repository's configured CI and security checks. Report exact commands and outcomes; do not claim checks passed if they were skipped or not run.

## Review and merge

Follow the repository's branch protection and required review rules. Security-sensitive changes require independent review. Do not bypass required checks or merge a change whose evidence is incomplete.

## Documentation

Update README, API, configuration, operations, security, and release notes when behavior or operational expectations change. Keep claims bounded to evidence from the exact release.

## License

By intentionally submitting a contribution for inclusion, you agree that it is submitted under the repository's Apache License 2.0 unless a separate written agreement says otherwise.
