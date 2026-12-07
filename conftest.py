import os

import pytest

# Set before test-module imports: some application modules build Settings at import time.
os.environ.setdefault(
    "LTA_API_KEY_PEPPER",
    "test-only-pepper-for-lta-ci-and-unit-tests-2026",
)


@pytest.fixture(autouse=True)
def isolate_runtime_state(monkeypatch, tmp_path):
    """Keep ledger, limiter, and credential state isolated between tests."""
    monkeypatch.setenv("LTA_API_KEY_PEPPER", "test-only-pepper-for-lta-ci-and-unit-tests-2026")
    monkeypatch.setenv(
        "LUCID_LEDGER_DB_PATH",
        str(tmp_path / "isolated_audit.db"),
    )

    try:
        from app.security import rate_limiter
        rate_limiter.reset()
    except Exception:
        pass

    yield

    try:
        from app.security import rate_limiter
        rate_limiter.reset()
    except Exception:
        pass