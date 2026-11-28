from __future__ import annotations
import time
from collections import defaultdict, deque


class SlidingWindowRateLimiter:
    def __init__(self, redis_url: str = "", max_requests: int = 60, window_seconds: float = 60.0) -> None:
        self.redis_url = redis_url
        self.max_requests = max_requests
        self.window_seconds = float(window_seconds)
        self._buckets: dict[str, deque[float]] = defaultdict(deque)

    def check(self, key: str, limit: int | None = None, now_ts: float | None = None) -> tuple[bool, int]:
        ts = time.time() if now_ts is None else float(now_ts)
        cap = self.max_requests if limit is None else int(limit)
        cutoff = ts - self.window_seconds
        b = self._buckets[key]
        while b and b[0] <= cutoff:
            b.popleft()
        if len(b) >= cap:
            rem = max(1, int((b[0] + self.window_seconds - ts) + 0.999))
            return False, rem
        b.append(ts)
        return True, 0

    def check_and_consume(self, key: str, now_ts: float = 0.0) -> tuple[bool, int]:
        return self.check(key=key, limit=self.max_requests, now_ts=now_ts)
