#!/usr/bin/env bash
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$REPO_ROOT"

echo "==> [1/4] Checking Python AST syntax across lta/ and scripts/..."
python3 - <<'PY'
import ast, pathlib
for folder in ("lta", "scripts"):
    for path in sorted(pathlib.Path(folder).rglob("*.py")):
        ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
print("AST check passed.")
PY

echo "==> [2/4] Running full pytest suite..."
rm -rf reports .coverage coverage.xml report.xml report.html
python3 -m pytest -o filterwarnings=default -W ignore::DeprecationWarning:fastapi.testclient -q
rm -rf reports .coverage coverage.xml report.xml report.html

echo "==> [3/4] Git status..."
git status -sb

if [[ "${1:-}" == "--push" ]]; then
    echo "==> [4/4] Pushing main and running live smoke test..."
    git push origin main
    python3 scripts/run_smoketest.py
else
    echo "==> [4/4] Dry run complete. Re-run with '--push' to push main and run live smoke tests."
fi
