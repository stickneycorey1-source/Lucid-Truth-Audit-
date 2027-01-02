from __future__ import annotations

import os
import time
import uuid

import pytest

from lta.public_beta_sessions import RedisPublicBetaSessionStore


@pytest.fixture
def redis_session_store():
    redis_url = os.getenv("LTA_PUBLIC_BETA_TEST_REDIS_URL", "").strip()
    if not redis_url:
        pytest.skip("LTA_PUBLIC_BETA_TEST_REDIS_URL is not configured; no Redis integration target")
    namespace = f"ci-{uuid.uuid4().hex}"
    store = RedisPublicBetaSessionStore(
        redis_url, ttl_seconds=30, max_sessions=4, namespace=namespace
    )
    store.ping()
    try:
        yield store
    finally:
        # Delete only this test namespace; never flush a shared Redis database.
        keys = list(store._client.scan_iter(match=f"{store._prefix}:*"))
        if keys:
            store._client.delete(*keys)
        store.close()


def test_redis_session_create_read_and_revoke(redis_session_store):
    store = redis_session_store
    session_id = "raw-session-id-that-must-not-be-a-redis-key"
    assert store.create(session_id, "truvell-public-beta", "csrf-test-token") is True
    assert store.get(session_id) == {
        "tenant_id": "truvell-public-beta",
        "csrf_token": "csrf-test-token",
    }

    keys = list(store._client.scan_iter(match=f"{store._prefix}:*"))
    assert keys
    assert all(session_id not in key for key in keys)

    store.delete(session_id)
    assert store.get(session_id) is None


def test_redis_session_capacity_is_bounded_and_expired_slots_are_reclaimed(
    redis_session_store,
):
    store = redis_session_store
    store._ttl = 1
    store._max = 1

    assert store.create("first-session", "tenant-a", "csrf-a") is True
    assert store.create("second-session", "tenant-a", "csrf-b") is False

    time.sleep(1.1)
    assert store.create("third-session", "tenant-a", "csrf-c") is True
    assert store.get("first-session") is None
    assert store.get("third-session") == {
        "tenant_id": "tenant-a",
        "csrf_token": "csrf-c",
    }


def test_redis_session_namespaces_are_isolated(redis_session_store):
    first = redis_session_store
    second = RedisPublicBetaSessionStore(
        os.environ["LTA_PUBLIC_BETA_TEST_REDIS_URL"],
        ttl_seconds=30,
        max_sessions=4,
        namespace=f"ci-isolated-{uuid.uuid4().hex}",
    )
    session_id = "same-session-id-in-two-namespaces"
    try:
        assert first.create(session_id, "tenant-one", "csrf-one") is True
        assert second.create(session_id, "tenant-two", "csrf-two") is True
        assert first.get(session_id)["tenant_id"] == "tenant-one"
        assert second.get(session_id)["tenant_id"] == "tenant-two"
    finally:
        keys = list(second._client.scan_iter(match=f"{second._prefix}:*"))
        if keys:
            second._client.delete(*keys)
        second.close()


def test_redis_session_store_rejects_plaintext_redis_urls():
    with pytest.raises(ValueError, match="rediss://"):
        RedisPublicBetaSessionStore("redis://127.0.0.1:6379/15")
