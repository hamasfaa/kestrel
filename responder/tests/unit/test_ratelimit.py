import threading
from concurrent.futures import ThreadPoolExecutor

import pytest

from kestrel.pipeline.ratelimit import TokenBucket


class FakeClock:
    def __init__(self) -> None:
        self.now = 0.0

    def __call__(self) -> float:
        return self.now


@pytest.mark.parametrize(("capacity", "refill"), [(0, 10), (10, 0)])
def test_invalid_params_raise(capacity: int, refill: int) -> None:
    with pytest.raises(ValueError, match="must be >="):
        TokenBucket(capacity=capacity, refill_per_minute=refill)


def test_drains_to_capacity_then_refuses() -> None:
    clock = FakeClock()
    bucket = TokenBucket(capacity=3, refill_per_minute=60, clock=clock)
    assert [bucket.try_acquire() for _ in range(4)] == [True, True, True, False]


def test_refills_over_time() -> None:
    clock = FakeClock()
    bucket = TokenBucket(capacity=2, refill_per_minute=60, clock=clock)  # 1 token/sec
    assert bucket.try_acquire()
    assert bucket.try_acquire()
    assert not bucket.try_acquire()
    clock.now = 1.0
    assert bucket.try_acquire()  # one token refilled
    assert not bucket.try_acquire()


def test_refill_capped_at_capacity() -> None:
    clock = FakeClock()
    bucket = TokenBucket(capacity=5, refill_per_minute=60, clock=clock)
    clock.now = 1000.0  # long idle must not overfill
    assert bucket.available == 5.0


def test_concurrent_acquire_respects_capacity() -> None:
    clock = FakeClock()  # frozen: no refill during the race
    capacity = 10
    bucket = TokenBucket(capacity=capacity, refill_per_minute=60, clock=clock)
    attempts = 100
    barrier = threading.Barrier(attempts)

    def grab() -> bool:
        barrier.wait()
        return bucket.try_acquire()

    with ThreadPoolExecutor(max_workers=attempts) as pool:
        results = list(pool.map(lambda _: grab(), range(attempts)))

    assert results.count(True) == capacity
