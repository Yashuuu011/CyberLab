"""Lightweight in-memory sliding-window rate limiter (zero Redis overhead)."""

import threading
import time
from collections import deque


class SlidingWindowRateLimiter:
    """Thread-safe bounded sliding-window rate limiter."""

    def __init__(self, max_buckets: int = 1000) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, deque[float]] = {}
        self._max_buckets = max_buckets

    def allow(self, key: str, max_requests: int, window_seconds: int) -> tuple[bool, int]:
        """Return (allowed, retry_after_seconds)."""
        now = time.monotonic()
        cutoff = now - window_seconds

        with self._lock:
            if len(self._buckets) >= self._max_buckets and key not in self._buckets:
                # Prune oldest expired keys to keep RAM tightly bounded
                expired = [k for k, dq in self._buckets.items() if not dq or dq[-1] < cutoff]
                for k in expired:
                    self._buckets.pop(k, None)
                if len(self._buckets) >= self._max_buckets:
                    self._buckets.pop(next(iter(self._buckets)), None)

            timestamps = self._buckets.setdefault(key, deque())
            while timestamps and timestamps[0] < cutoff:
                timestamps.popleft()

            if len(timestamps) >= max_requests:
                retry_after = max(1, int(window_seconds - (now - timestamps[0])) + 1)
                return False, retry_after

            timestamps.append(now)
            return True, 0

    def reset(self) -> None:
        """Clear all rate-limit counters (used in automated tests)."""
        with self._lock:
            self._buckets.clear()


rate_limiter = SlidingWindowRateLimiter()

