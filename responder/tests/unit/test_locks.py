import threading
import time
from concurrent.futures import ThreadPoolExecutor

from kestrel.pipeline.locks import PerPodLocks


def test_serializes_same_pod() -> None:
    locks = PerPodLocks()
    counter = 0
    iterations = 200
    workers = 16

    def bump() -> None:
        nonlocal counter
        with locks.acquire("ns", "pod"):
            local = counter  # read-modify-write is safe only under the lock
            time.sleep(0)  # yield to tempt a race if the lock did not hold
            counter = local + 1

    with ThreadPoolExecutor(max_workers=workers) as pool:
        list(pool.map(lambda _: bump(), range(iterations)))

    assert counter == iterations
    assert len(locks) == 0  # every entry evicted once idle


def test_different_pods_run_concurrently() -> None:
    locks = PerPodLocks()
    both_inside = threading.Barrier(2, timeout=5)

    def hold(pod: str) -> None:
        with locks.acquire("ns", pod):
            both_inside.wait()  # only passes if both pods are inside their locks at once

    with ThreadPoolExecutor(max_workers=2) as pool:
        futures = [pool.submit(hold, "pod-a"), pool.submit(hold, "pod-b")]
        for future in futures:
            future.result()  # raises BrokenBarrierError on timeout if they serialized


def test_lock_reused_while_contended_then_evicted() -> None:
    locks = PerPodLocks()
    started = threading.Event()
    release = threading.Event()

    def holder() -> None:
        with locks.acquire("ns", "pod"):
            started.set()
            release.wait(timeout=5)

    t = threading.Thread(target=holder)
    t.start()
    started.wait(timeout=5)
    assert len(locks) == 1  # one holder present
    release.set()
    t.join(timeout=5)
    assert len(locks) == 0  # evicted after the holder left
