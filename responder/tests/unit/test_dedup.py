import threading
from concurrent.futures import ThreadPoolExecutor

from kestrel.pipeline.dedup import Deduplicator


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


def test_first_is_not_duplicate_then_within_window_is() -> None:
    clock = FakeClock()
    dedup = Deduplicator(window_seconds=60.0, clock=clock)
    assert dedup.is_duplicate("r", "ns", "pod") is False
    assert dedup.is_duplicate("r", "ns", "pod") is True
    clock.now = 59.9
    assert dedup.is_duplicate("r", "ns", "pod") is True


def test_window_expiry_starts_fresh() -> None:
    clock = FakeClock()
    dedup = Deduplicator(window_seconds=60.0, clock=clock)
    assert dedup.is_duplicate("r", "ns", "pod") is False
    clock.now = 60.0  # window is [first, first + window)
    assert dedup.is_duplicate("r", "ns", "pod") is False


def test_window_is_not_extended_by_duplicates() -> None:
    clock = FakeClock()
    dedup = Deduplicator(window_seconds=10.0, clock=clock)
    assert dedup.is_duplicate("r", "ns", "pod") is False
    clock.now = 9.0
    assert dedup.is_duplicate("r", "ns", "pod") is True  # still within the original window
    clock.now = 10.0
    assert dedup.is_duplicate("r", "ns", "pod") is False  # original window lapsed, not extended


def test_distinct_keys_are_independent() -> None:
    dedup = Deduplicator(window_seconds=60.0)
    assert dedup.is_duplicate("r", "ns", "pod-a") is False
    assert dedup.is_duplicate("r", "ns", "pod-b") is False
    assert dedup.is_duplicate("other", "ns", "pod-a") is False


def test_sweep_removes_expired() -> None:
    clock = FakeClock()
    dedup = Deduplicator(window_seconds=10.0, clock=clock)
    dedup.is_duplicate("r", "ns", "pod")
    assert len(dedup) == 1
    clock.now = 10.0
    assert dedup.sweep() == 1
    assert len(dedup) == 0


def test_concurrent_identical_events_yield_exactly_one() -> None:
    dedup = Deduplicator(window_seconds=60.0)
    threads = 64
    barrier = threading.Barrier(threads)

    def hit() -> bool:
        barrier.wait()  # release all at once to maximise contention
        return dedup.is_duplicate("r", "ns", "pod")

    with ThreadPoolExecutor(max_workers=threads) as pool:
        results = list(pool.map(lambda _: hit(), range(threads)))

    assert results.count(False) == 1  # exactly one incident, the rest deduplicated
    assert results.count(True) == threads - 1
