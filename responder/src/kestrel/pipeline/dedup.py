"""Deduplication of identical events within a time window (FR-SAF-01).

Falco can emit the same rule for the same pod many times a second. The responder collapses these to
one incident per ``(rule, namespace, pod)`` key within ``window_seconds``, timed from the first
sighting. Runs in the HTTP handler so duplicates never enter the queue. Thread-safe: the store is a
plain dict guarded by a ``threading.Lock``, swept on access and by a periodic task.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable

DedupKey = tuple[str, str, str]


class Deduplicator:
    def __init__(self, window_seconds: float, clock: Callable[[], float] = time.monotonic) -> None:
        self._window = window_seconds
        self._clock = clock
        self._first_seen: dict[DedupKey, float] = {}
        self._lock = threading.Lock()

    def is_duplicate(self, rule: str, namespace: str, pod: str) -> bool:
        """Record the key and report whether it was already seen inside the window.

        The first call for a key (or the first after its window lapses) returns ``False`` and starts
        a fresh window; calls within that window return ``True``. The window is not extended by
        duplicates, so a continuous flood still clears one window after it began.
        """
        key = (rule, namespace, pod)
        now = self._clock()
        with self._lock:
            self._sweep_locked(now)
            first = self._first_seen.get(key)
            if first is not None and now - first < self._window:
                return True
            self._first_seen[key] = now
            return False

    def sweep(self) -> int:
        """Drop expired keys. Returns how many were removed. For the periodic maintenance task."""
        with self._lock:
            return self._sweep_locked(self._clock())

    def _sweep_locked(self, now: float) -> int:
        expired = [k for k, first in self._first_seen.items() if now - first >= self._window]
        for key in expired:
            del self._first_seen[key]
        return len(expired)

    def __len__(self) -> int:
        with self._lock:
            return len(self._first_seen)
