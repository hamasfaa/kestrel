"""Per-pod action serialization (FR-SAF-05).

Two incidents for the same pod must not run their actions at once (e.g. terminate racing evidence
collection). Each ``(namespace, pod)`` gets its own ``threading.Lock``, handed out from a map behind
a global lock. Entries are reference-counted and evicted when the last holder leaves, so it
never grows without bound. Locks for different pods are independent, so unrelated incidents proceed
in parallel.
"""

from __future__ import annotations

import threading
from collections.abc import Iterator
from contextlib import contextmanager
from dataclasses import dataclass

PodKey = tuple[str, str]


@dataclass
class _Entry:
    lock: threading.Lock
    holders: int  # waiting + holding; protected by the owning PerPodLocks global lock


class PerPodLocks:
    def __init__(self) -> None:
        self._global = threading.Lock()
        self._entries: dict[PodKey, _Entry] = {}

    @contextmanager
    def acquire(self, namespace: str, pod: str) -> Iterator[None]:
        key = (namespace, pod)
        with self._global:
            entry = self._entries.get(key)
            if entry is None:
                entry = _Entry(lock=threading.Lock(), holders=0)
                self._entries[key] = entry
            entry.holders += 1
        entry.lock.acquire()  # outside the global lock so waiting never blocks other pods
        try:
            yield
        finally:
            entry.lock.release()
            with self._global:
                entry.holders -= 1
                if entry.holders == 0:
                    del self._entries[key]

    def __len__(self) -> int:
        """Number of live pod locks. Should return to 0 once all holders have left."""
        with self._global:
            return len(self._entries)
