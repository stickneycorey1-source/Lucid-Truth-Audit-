from __future__ import annotations

from collections import OrderedDict, deque
from dataclasses import dataclass
import logging
import math
import time
from threading import RLock
from typing import Callable, Deque, Iterator, Optional

logger = logging.getLogger("lta.rate_limiter")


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
    ) -> None:
        self.max_requests = _require_pos_int(max_requests, "max_requests")
        self.max_keys = _require_pos_int(max_keys, "max_keys")
        self.window_seconds = _require_finite_pos_float(window_seconds, "window_seconds")
        self.prune_interval_seconds = _require_finite_pos_float(
            prune_interval_seconds, "prune_interval_seconds"
        )
        self.redis_url = redis_url or ""
        self._clock = clock
        self._lock = RLock()
        self._buckets: OrderedDict[str, Deque[float]] = OrderedDict()
        self._last_prune: float = float(self._clock())

        if self.redis_url:
            logger.warning(
                "SlidingWindowRateLimiter received redis_url, but Redis "
                "storage is not implemented; using local process memory."
            )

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
        with self._lock:
            return self._prune_at(float(self._clock()))

    def tracked_keys(self) -> int:
        with self._lock:
            self._prune_at(float(self._clock()))
            return len(self._buckets)

    def check(self, key: str = "default", limit: Optional[int] = None) -> RateLimitDecision:
        with self._lock:
            return self._check_locked(key=key, limit=limit)

    def _check_locked(self, key: str = "default", limit: Optional[int] = None) -> RateLimitDecision:
        now = float(self._clock())
        effective_limit = self.max_requests if limit is None else int(limit)

        if (now - self._last_prune) >= self.prune_interval_seconds:
            self._prune_at(now)

        if effective_limit <= 0:
            retry_s = self.window_seconds
            return RateLimitDecision(
                allowed=False,
                remaining=0,
                limit=effective_limit,
                retry_after_seconds=retry_s,
                retry_after=retry_s,
            )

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
            return RateLimitDecision(
                allowed=False,
                remaining=0,
                limit=effective_limit,
                retry_after_seconds=wait_s,
                retry_after=wait_s,
            )

        dq.append(now)
        self._buckets.move_to_end(key)
        rem = max(0, effective_limit - len(dq))
        return RateLimitDecision(
            allowed=True,
            remaining=rem,
            limit=effective_limit,
            retry_after_seconds=0.0,
            retry_after=0.0,
        )

    def allow(self, key: str = "default", limit: Optional[int] = None) -> tuple[bool, int, float]:
        res = self.check(key=key, limit=limit)
        return (res.allowed, res.remaining, res.retry_after_seconds)

    def is_allowed(self, key: str = "default", limit: Optional[int] = None) -> bool:
        return self.check(key=key, limit=limit).allowed

    def reset(self, key: Optional[str] = None) -> None:
        with self._lock:
            if key is None:
                self._buckets.clear()
            else:
                self._buckets.pop(key, None)
