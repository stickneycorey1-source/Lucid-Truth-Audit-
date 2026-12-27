from __future__ import annotations

from typing import Any

import pytest

from lta import public_beta_sessions


class FakeRedis:
    def __init__(self) -> None:
        self.values: dict[str, str] = {}
        self.members: dict[str, float] = {}

    def ping(self) -> bool:
        return True

    def eval(self, _script: str, numkeys: int, *args: Any) -> int:
        index, key = args[:2]
        now, maximum, ttl, payload, member = args[2:]
        self.members = {
            item: expiry for item, expiry in self.members.items() if expiry > float(now)
        }
        if len(self.members) >= int(maximum):
            return 0
        self.values[str(key)] = str(payload)
        self.members[str(member)] = float(now) + int(ttl)
        return 1

    def get(self, key: str) -> str | None:
        return self.values.get(key)

    def pipeline(self, transaction: bool = True) -> "FakePipeline":
        return FakePipeline(self)

    def close(self) -> None:
        return None


class FakePipeline:
    def __init__(self, redis_client: FakeRedis) -> None:
        self.client = redis_client
        self.operations: list[tuple[str, str, str | None]] = []

    def delete(self, key: str) -> "FakePipeline":
        self.operations.append(("delete", key, None))
        return self

    def zrem(self, key: str, member: str) -> "FakePipeline":
        self.operations.append(("zrem", key, member))
        return self

    def execute(self) -> list[int]:
        results = []
        for operation, key, member in self.operations:
            if operation == "delete":
                results.append(int(self.client.values.pop(key, None) is not None))
            else:
                results.append(int(self.client.members.pop(str(member), None) is not None))
        return results


def _store(monkeypatch: pytest.MonkeyPatch, *, maximum: int = 2) -> tuple[public_beta_sessions.RedisPublicBetaSessionStore, FakeRedis]:
    fake = FakeRedis()
    monkeypatch.setattr(public_beta_sessions.redis.Redis, "from_url", lambda *_a, **_k: fake)
    return public_beta_sessions.RedisPublicBetaSessionStore(
        "rediss://localhost:6379/15", ttl_seconds=60, max_sessions=maximum
    ), fake


def test_redis_session_store_persists_only_tenant_and_csrf(monkeypatch: pytest.MonkeyPatch) -> None:
    store, fake = _store(monkeypatch)
    assert store.ping()
    assert store.create("raw-session-token", "public-tenant", "csrf-secret")
    assert store.get("raw-session-token") == {
        "tenant_id": "public-tenant",
        "csrf_token": "csrf-secret",
    }
    assert "raw-session-token" not in " ".join(fake.values)
    assert "raw-session-token" not in " ".join(fake.members)


def test_redis_session_store_enforces_shared_capacity_and_revocation(monkeypatch: pytest.MonkeyPatch) -> None:
    store, _fake = _store(monkeypatch, maximum=1)
    assert store.create("session-one", "tenant", "csrf-one")
    assert not store.create("session-two", "tenant", "csrf-two")
    store.delete("session-one")
    assert store.get("session-one") is None
    assert store.create("session-two", "tenant", "csrf-two")


def test_redis_session_store_returns_none_for_missing_session(monkeypatch: pytest.MonkeyPatch) -> None:
    store, _fake = _store(monkeypatch)
    assert store.get("not-present") is None



def test_redis_session_store_requires_tls(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(
        public_beta_sessions.redis.Redis,
        "from_url",
        lambda *_a, **_k: pytest.fail("Redis client must not be constructed for plaintext URLs"),
    )
    with pytest.raises(ValueError, match="rediss://"):
        public_beta_sessions.RedisPublicBetaSessionStore("redis://localhost:6379/15")


@pytest.mark.parametrize(
    "payload",
    [
        "not-json",
        "[]",
        '{"tenant_id":"tenant","csrf_token":"csrf","is_admin":true}',
        '{"tenant_id":"","csrf_token":"csrf"}',
        '{"tenant_id":"tenant","csrf_token":""}',
        '{"tenant_id":"x","csrf_token":"' + ("x" * 257) + '"}',
    ],
)
def test_redis_session_store_rejects_invalid_payload_schema(
    monkeypatch: pytest.MonkeyPatch, payload: str
) -> None:
    store, fake = _store(monkeypatch)
    digest = store._digest("tampered-session")
    fake.values[f"{store._prefix}:session:{digest}"] = payload
    assert store.get("tampered-session") is None
