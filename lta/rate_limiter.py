from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import logging
import math
import threading
import time
from typing import Callable, Optional

logger = logging.getLogger("lucid_truth_audit.rate_limiter")


def _validate_positive_finite(name: str, value: float | int, *, allow_zero: bool = False) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise ValueError(f"{name} must be a finite number")
    val = float(value)
    if not math.isfinite(val):
        raise ValueError(f"{name} must be finite")
    if allow_zero:
        if val < 0.0:
            raise ValueError(f"{name} must be >= 0")
    else:
        if val <= 0.0:
            raise ValueError(f"{name} must be > 0")
    return val


def _validate_positive_int(name: str, value: int) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        if isinstance(value, float) and math.isfinite(value) and value.is_integer():
            value = int(value)
        else:
            raise ValueError(f"{name} must be a positive integer")
    if value < 1:
        raise ValueError(f"{name} must be >= 1")
    return value


@dataclass
class RateLimitResult:
    allowed: bool
    remaining: int
    retry_after: float = 0.0
    limit: int = 0


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with LRU key cap and periodic pruning."""

    def __init__(
        self,
        max_requests: int = 60,
        window_seconds: float = 60.0,
        *,
        limit: Optional[int] = None,
        max_keys: int = 10_000,
        prune_interval_seconds: float = 60.0,
        clock: Optional[Callable[[], float]] = None,
        redis_url: str = "",
    ) -> None:
        effective_max = limit if limit is not None else max_requests
        self.max_requests: int = _validate_positive_int("max_requests", effective_max)
        self.window_seconds: float = _validate_positive_finite("window_seconds", window_seconds)
        self.max_keys: int = _validate_positive_int("max_keys", max_keys)
        self.prune_interval_seconds: float = _validate_positive_finite(
            "prune_interval_seconds", prune_interval_seconds
        )
        self._clock: Callable[[], float] = clock if clock is not None else time.monotonic
        self.redis_url: str = (redis_url or "").strip()

        if self.redis_url:
            logger.warning(
                "SlidingWindowRateLimiter configured with redis_url=%s, but using local in-memory storage.",
                self.redis_url,
            )

        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._lock = threading.Lock()
        self._last_prune: float = self._clock()

    def _evict_expired_from_bucket(self, bucket: deque[float], cutoff: float) -> None:
        while bucket and bucket[0] <= cutoff:
            bucket.popleft()

    def prune_expired(self, now: Optional[float] = None) -> int:
        """Remove expired timestamps and empty key buckets; return number of evicted keys."""
        ts = self._clock() if now is None else float(now)
        cutoff = ts - self.window_seconds
        removed_keys = 0
        with self._lock:
            empty_keys: list[str] = []
            for key, bucket in self._buckets.items():
                self._evict_expired_from_bucket(bucket, cutoff)
                if not bucket:
                    empty_keys.append(key)
            for key in empty_keys:
                del self._buckets[key]
                removed_keys += 1
            self._last_prune = ts
        return removed_keys

    def allow(
        self,
        key: str = "default",
        *,
        limit: Optional[int] = None,
        cost: int = 1,
    ) -> RateLimitResult:
        """Record a request if under the limit and return a RateLimitResult."""
        effective_limit = self.max_requests if limit is None else int(limit)
        if effective_limit <= 0:
            return RateLimitResult(
                allowed=False,
                remaining=0,
                retry_after=self.window_seconds,
                limit=max(0, effective_limit),
            )

        now = self._clock()
        cutoff = now - self.window_seconds
        bucket_key = str(key or "default")

        with self._lock:
            if (now - self._last_prune) >= self.prune_interval_seconds:
                empty = []
                for k, b in self._buckets.items():
                    self._evict_expired_from_bucket(b, cutoff)
                    if not b:
                        empty.append(k)
                for k in empty:
                    del self._buckets[k]
                self._last_prune = now

            bucket = self._buckets.get(bucket_key)
            if bucket is None:
                while len(self._buckets) >= self.max_keys:
                    self._buckets.popitem(last=False)
                bucket = deque()
                self._buckets[bucket_key] = bucket
            else:
                self._buckets.move_to_end(bucket_key, last=True)
                self._evict_expired_from_bucket(bucket, cutoff)

            count = len(bucket)
            if count + cost > effective_limit:
                oldest = bucket[0] if bucket else now
                retry_after = max(0.0, (oldest + self.window_seconds) - now)
                return RateLimitResult(
                    allowed=False,
                    remaining=0,
                    retry_after=retry_after,
                    limit=effective_limit,
                )

            for _ in range(max(1, cost)):
                bucket.append(now)

            remaining = max(0, effective_limit - len(bucket))
            return RateLimitResult(
                allowed=True,
                remaining=remaining,
                retry_after=0.0,
                limit=effective_limit,
            )

    def check(self, key: str = "default", *, limit: Optional[int] = None) -> tuple[bool, int, float]:
        """Tuple-returning wrapper: (allowed, remaining, retry_after)."""
        res = self.allow(key, limit=limit)
        return res.allowed, res.remaining, res.retry_after

    def is_allowed(self, key: str = "default", *, limit: Optional[int] = None) -> bool:
        return self.allow(key, limit=limit).allowed

    def reset(self, key: Optional[str] = None) -> None:
        """Reset rate-limit state for one key or all tracked keys."""
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(str(key), None)

    def __len__(self) -> int:
        with self._lock:
            return len(self._buckets)
