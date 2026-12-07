from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import hashlib
import logging
import math
import time
import uuid
from threading import RLock
from typing import Callable, Deque, Iterator, Optional

logger = logging.getLogger("lta.rate_limiter")


class RateLimiterUnavailable(RuntimeError):
    """Raised when the configured shared rate-limit backend cannot enforce a decision."""


def _require_pos_int(value: object, name: str) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < 1:
        raise ValueError(f"{name} must be a positive integer >= 1")
    return value


def _require_finite_pos_float(value: object, name: str) -> float:
    if isinstance(value, bool):
        raise ValueError(f"{name} must be a finite number > 0")
    try:
        val = float(value)  # type: ignore[arg-type]
    except (TypeError, ValueError) as exc:
        raise ValueError(f"{name} must be a finite number > 0") from exc
    if not math.isfinite(val) or val <= 0.0:
        raise ValueError(f"{name} must be a finite number > 0")
    return val


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    remaining: int
    limit: int
    retry_after_seconds: float = 0.0
    retry_after: int = 0

    def __iter__(self) -> Iterator[object]:
        yield self.allowed
        yield self.remaining


# One atomic Redis operation: prune, count, decide, insert, and set expiry.
# Redis server time is used so workers on different hosts share one time base.
_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local window_ms = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local member = ARGV[3]
local t = redis.call('TIME')
local now_ms = (tonumber(t[1]) * 1000) + math.floor(tonumber(t[2]) / 1000)
local cutoff = now_ms - window_ms
redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local count = redis.call('ZCARD', key)
if count >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest[2] then
        retry_ms = math.max(1, tonumber(oldest[2]) + window_ms - now_ms)
    end
    redis.call('PEXPIRE', key, window_ms + 1000)
    return {0, 0, retry_ms}
end
redis.call('ZADD', key, now_ms, member)
count = count + 1
redis.call('PEXPIRE', key, window_ms + 1000)
return {1, math.max(0, limit - count), 0}
"""


class SlidingWindowRateLimiter:
    def __init__(
        self,
        max_requests: int = 60,
        window_seconds: float = 60.0,
        *,
        max_keys: int = 10000,
        prune_interval_seconds: float = 60.0,
        redis_url: Optional[str] = None,
        clock: Callable[[], float] = time.monotonic,
        redis_client: object = None,
    ) -> None:
        self.max_requests = _require_pos_int(max_requests, "max_requests")
        self.max_keys = _require_pos_int(max_keys, "max_keys")
        self.window_seconds = _require_finite_pos_float(window_seconds, "window_seconds")
        self.prune_interval_seconds = _require_finite_pos_float(
            prune_interval_seconds, "prune_interval_seconds"
        )
        self.redis_url = (redis_url or "").strip()
        self._clock = clock
        self._lock = RLock()
        self._buckets: OrderedDict[str, Deque[float]] = OrderedDict()
        self._last_prune: float = float(self._clock())
        self._redis = redis_client
        self._redis_script = None

        if self.redis_url and self._redis is None:
            try:
                from redis import Redis
                self._redis = Redis.from_url(
                    self.redis_url,
                    decode_responses=False,
                    socket_connect_timeout=1.0,
                    socket_timeout=1.0,
                    health_check_interval=30,
                )
            except Exception as exc:
                raise ValueError("LTA_REDIS_URL is configured but the Redis client could not be initialized") from exc
        if self._redis is not None:
            self._redis_script = self._redis.register_script(_REDIS_SLIDING_WINDOW_LUA)

    @property
    def uses_shared_backend(self) -> bool:
        return self._redis is not None

    def ping(self) -> bool:
        """Check the configured backend without consuming a rate-limit slot."""
        if self._redis is None:
            return True
        try:
            return bool(self._redis.ping())
        except Exception as exc:
            logger.error("Shared rate limiter health check failed (%s)", type(exc).__name__)
            raise RateLimiterUnavailable("Shared rate limiter unavailable") from exc

    def _redis_check(self, key: str, limit: int) -> RateLimitDecision:
        if limit <= 0:
            return RateLimitDecision(False, 0, limit, self.window_seconds, math.ceil(self.window_seconds))
        # Hash caller-controlled identifiers so Redis keys are bounded and do not expose tenant/IP strings.
        digest = hashlib.sha256(str(key).encode("utf-8")).hexdigest()
        redis_key = f"lta:rate:v1:{digest}"
        member = uuid.uuid4().hex
        try:
            result = self._redis_script(
                keys=[redis_key],
                args=[max(1, int(self.window_seconds * 1000)), limit, member],
                client=self._redis,
            )
            allowed, remaining, retry_ms = (int(value) for value in result)
            retry_seconds = max(0.0, retry_ms / 1000.0)
            return RateLimitDecision(
                allowed=bool(allowed),
                remaining=max(0, remaining),
                limit=limit,
                retry_after_seconds=retry_seconds,
                retry_after=math.ceil(retry_seconds),
            )
        except Exception as exc:
            logger.error("Shared rate limiter unavailable; request denied (%s)", type(exc).__name__)
            raise RateLimiterUnavailable("Shared rate limiter unavailable") from exc

    def _prune_at(self, now: float) -> int:
        cutoff = now - self.window_seconds
        removed_count = 0
        stale_keys = []
        for k, dq in self._buckets.items():
            while dq and dq[0] <= cutoff:
                dq.popleft()
                removed_count += 1
            if not dq:
                stale_keys.append(k)
        for k in stale_keys:
            del self._buckets[k]
        self._last_prune = now
        return removed_count

    def prune_expired(self) -> int:
        if self._redis is not None:
            return 0  # Redis expires each bucket automatically.
        with self._lock:
            return self._prune_at(float(self._clock()))

    def tracked_keys(self) -> int:
        if self._redis is not None:
            return 0  # Redis keyspace is intentionally not enumerated.
        with self._lock:
            self._prune_at(float(self._clock()))
            return len(self._buckets)

    def check(self, key: str = "default", limit: Optional[int] = None) -> RateLimitDecision:
        effective_limit = self.max_requests if limit is None else int(limit)
        if self._redis is not None:
            return self._redis_check(key, effective_limit)
        with self._lock:
            return self._check_locked(key=key, limit=effective_limit)

    def _check_locked(self, key: str = "default", limit: Optional[int] = None) -> RateLimitDecision:
        now = float(self._clock())
        effective_limit = self.max_requests if limit is None else int(limit)

        if (now - self._last_prune) >= self.prune_interval_seconds:
            self._prune_at(now)

        if effective_limit <= 0:
            retry_s = self.window_seconds
            return RateLimitDecision(False, 0, effective_limit, retry_s, math.ceil(retry_s))

        cutoff = now - self.window_seconds
        dq = self._buckets.get(key)
        if dq is not None:
            while dq and dq[0] <= cutoff:
                dq.popleft()
            if not dq:
                del self._buckets[key]
                dq = None
            else:
                self._buckets.move_to_end(key)

        if dq is None:
            while len(self._buckets) >= self.max_keys:
                self._buckets.popitem(last=False)
            dq = deque()
            self._buckets[key] = dq

        if len(dq) >= effective_limit:
            blocking_idx = max(0, len(dq) - effective_limit)
            blocking_ts = dq[blocking_idx]
            wait_s = max(0.0, (blocking_ts + self.window_seconds) - now)
            return RateLimitDecision(False, 0, effective_limit, wait_s, math.ceil(wait_s))

        dq.append(now)
        self._buckets.move_to_end(key)
        rem = max(0, effective_limit - len(dq))
        return RateLimitDecision(True, rem, effective_limit, 0.0, 0)

    def allow(self, key: str = "default", limit: Optional[int] = None) -> tuple[bool, int, float]:
        res = self.check(key=key, limit=limit)
        return (res.allowed, res.remaining, res.retry_after_seconds)

    def is_allowed(self, key: str = "default", limit: Optional[int] = None) -> bool:
        return self.check(key=key, limit=limit).allowed

    def reset(self, key: Optional[str] = None) -> None:
        if self._redis is not None:
            if key is None:
                raise ValueError("A shared Redis limiter requires an explicit key for reset")
            digest = hashlib.sha256(str(key).encode("utf-8")).hexdigest()
            self._redis.delete(f"lta:rate:v1:{digest}")
            return
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)
