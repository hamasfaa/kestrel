"""Global token-bucket rate limit on incidents that reach action execution (FR-SAF-02).

One bucket per process, consumed once per incident at the action step. When it is empty the
incident still gets an audit record and a metric, but no action runs (result ``rate_limited``). This
bounds how fast the responder acts regardless of how hard Falco fires. Thread-safe.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable


class TokenBucket:
    def __init__(
        self,
        capacity: int,
        refill_per_minute: int,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        if capacity < 1:
            raise ValueError("capacity must be >= 1")
        if refill_per_minute < 1:
            raise ValueError("refill_per_minute must be >= 1")
        self._capacity = float(capacity)
        self._refill_per_second = refill_per_minute / 60.0
        self._clock = clock
        self._tokens = float(capacity)
        self._updated_at = clock()
        self._lock = threading.Lock()

    def try_acquire(self, tokens: float = 1.0) -> bool:
        """Take ``tokens``, refilling for elapsed time first. False if not enough."""
        with self._lock:
            self._refill_locked()
            if self._tokens >= tokens:
                self._tokens -= tokens
                return True
            return False

    @property
    def available(self) -> float:
        with self._lock:
            self._refill_locked()
            return self._tokens

    def _refill_locked(self) -> None:
        now = self._clock()
        elapsed = now - self._updated_at
        self._updated_at = now
        self._tokens = min(self._capacity, self._tokens + elapsed * self._refill_per_second)
