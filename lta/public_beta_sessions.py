"""Shared Redis-backed session storage for the Truvell Public beta."""
from __future__ import annotations

import hashlib
import json
import re
from typing import Any
from urllib.parse import urlsplit

import redis


_CREATE_SESSION = """
local now = tonumber(ARGV[1])
local max_sessions = tonumber(ARGV[2])
local ttl = tonumber(ARGV[3])
redis.call('ZREMRANGEBYSCORE', KEYS[1], '-inf', now)
if redis.call('ZCARD', KEYS[1]) >= max_sessions then
    return 0
end
redis.call('SET', KEYS[2], ARGV[4], 'EX', ttl)
redis.call('ZADD', KEYS[1], now + ttl, ARGV[5])
redis.call('EXPIRE', KEYS[1], ttl)
return 1
"""


class RedisPublicBetaSessionStore:
    """Bounded, expiring, cross-instance session store.

    Raw browser session IDs are never used as Redis keys or index members.
    The sorted-set capacity check and insertion are atomic in one Lua script.
    """

    def __init__(
        self,
        redis_url: str,
        *,
        ttl_seconds: int = 1800,
        max_sessions: int = 256,
        namespace: str = "production",
    ) -> None:
        if not isinstance(redis_url, str) or not redis_url.strip():
            raise ValueError("A Redis URL is required")
        parsed_redis_url = urlsplit(redis_url.strip())
        if parsed_redis_url.scheme.lower() != "rediss" or not parsed_redis_url.hostname:
            raise ValueError("Public beta Redis must use a rediss:// URL with a hostname")
        if ttl_seconds < 1 or max_sessions < 1:
            raise ValueError("Session TTL and capacity must be positive")
        self._client = redis.Redis.from_url(
            redis_url,
            decode_responses=True,
            socket_connect_timeout=2,
            socket_timeout=2,
            health_check_interval=30,
        )
        self._ttl = int(ttl_seconds)
        self._max = int(max_sessions)
        safe_namespace = (
            re.sub(r"[^a-zA-Z0-9_-]", "-", str(namespace or "production").strip())[:48]
            or "production"
        )
        self._prefix = f"truvell:{safe_namespace}:public-beta"
        self._index = f"{self._prefix}:sessions"

    @staticmethod
    def _digest(session_id: str) -> str:
        return hashlib.sha256(session_id.encode("utf-8")).hexdigest()

    def ping(self) -> bool:
        return bool(self._client.ping())

    def create(self, session_id: str, tenant_id: str, csrf_token: str) -> bool:
        import time

        digest = self._digest(session_id)
        payload = json.dumps(
            {"tenant_id": tenant_id, "csrf_token": csrf_token},
            separators=(",", ":"),
        )
        result = self._client.eval(
            _CREATE_SESSION,
            2,
            self._index,
            f"{self._prefix}:session:{digest}",
            int(time.time()),
            self._max,
            self._ttl,
            payload,
            digest,
        )
        return bool(result)

    def get(self, session_id: str) -> dict[str, Any] | None:
        raw = self._client.get(f"{self._prefix}:session:{self._digest(session_id)}")
        if raw is None:
            return None
        try:
            value = json.loads(raw)
        except (TypeError, ValueError):
            return None
        if (
            not isinstance(value, dict)
            or set(value) != {"tenant_id", "csrf_token"}
            or not isinstance(value.get("tenant_id"), str)
            or not value["tenant_id"]
            or len(value["tenant_id"]) > 128
            or not isinstance(value.get("csrf_token"), str)
            or not value["csrf_token"]
            or len(value["csrf_token"]) > 256
        ):
            return None
        return value

    def delete(self, session_id: str) -> None:
        digest = self._digest(session_id)
        pipe = self._client.pipeline(transaction=True)
        pipe.delete(f"{self._prefix}:session:{digest}")
        pipe.zrem(self._index, digest)
        pipe.execute()

    def close(self) -> None:
        self._client.close()
