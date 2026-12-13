"""Real Redis integration tests for cross-instance rate-limit enforcement.

Set LTA_TEST_REDIS_URL to run these tests. CI supplies an ephemeral Redis service;
local runs without the variable skip cleanly.
"""
from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
import os
import time
import uuid

import pytest

from lta.rate_limiter import SlidingWindowRateLimiter

def require_ci_redis_url() -> str:
    url = (os.getenv("LTA_TEST_REDIS_URL") or "").strip()
    ci_flag = (os.getenv("CI") or "").strip().lower() in ("1", "true", "yes")
    if ci_flag and not url:
        pytest.fail("CI is set but LTA_TEST_REDIS_URL is empty; Redis integration tests must fail closed in CI")
    return url


REDIS_URL = require_ci_redis_url()
pytestmark = pytest.mark.skipif(not REDIS_URL, reason="LTA_TEST_REDIS_URL is not configured")


def _new_bucket() -> str:
    return f"integration:{uuid.uuid4().hex}"


def test_two_limiter_instances_share_atomic_request_budget() -> None:
    bucket = _new_bucket()
    first = SlidingWindowRateLimiter(redis_url=REDIS_URL)
    second = SlidingWindowRateLimiter(redis_url=REDIS_URL)
    try:
        def check(index: int) -> bool:
            limiter = first if index % 2 == 0 else second
            return limiter.check(bucket, limit=7).allowed

        with ThreadPoolExecutor(max_workers=20) as executor:
            decisions = list(executor.map(check, range(80)))

        assert sum(decisions) == 7
    finally:
        first.reset(bucket)


def test_redis_window_expires_and_allows_new_request() -> None:
    bucket = _new_bucket()
    limiter = SlidingWindowRateLimiter(redis_url=REDIS_URL, window_seconds=0.2)
    try:
        assert limiter.check(bucket, limit=1).allowed is True
        denied = limiter.check(bucket, limit=1)
        assert denied.allowed is False
        assert denied.retry_after_seconds > 0

        time.sleep(0.3)
        assert limiter.check(bucket, limit=1).allowed is True
    finally:
        limiter.reset(bucket)
