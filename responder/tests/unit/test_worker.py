import asyncio
import json
import threading
import time
from pathlib import Path

import pytest

from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.pipeline.sink import SubmitResult
from kestrel.pipeline.worker import WorkerPool

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


pytestmark = pytest.mark.anyio


def make_incident() -> Incident:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    return Incident.from_event(FalcoEvent.model_validate(data))


# --- submit / backpressure --------------------------------------------------


@pytest.mark.parametrize(("queue_size", "workers"), [(0, 1), (1, 0)])
def test_invalid_sizes_raise(queue_size: int, workers: int) -> None:
    with pytest.raises(ValueError, match="must be >="):
        WorkerPool(handler=lambda _: None, queue_size=queue_size, workers=workers)


async def test_submit_accepts_when_room() -> None:
    pool = WorkerPool(handler=lambda _: None, queue_size=2)
    assert await pool.submit(make_incident()) is SubmitResult.ACCEPTED


async def test_submit_queue_full_increments_counter() -> None:
    pool = WorkerPool(handler=lambda _: None, queue_size=1)
    assert await pool.submit(make_incident()) is SubmitResult.ACCEPTED
    assert await pool.submit(make_incident()) is SubmitResult.QUEUE_FULL
    assert pool.counters.dropped_queue_full == 1


async def test_submit_refused_while_shutting_down() -> None:
    pool = WorkerPool(handler=lambda _: None)
    pool.start()
    await pool.shutdown(grace_seconds=1.0)
    assert await pool.submit(make_incident()) is SubmitResult.QUEUE_FULL


# --- processing -------------------------------------------------------------


async def test_workers_process_incidents() -> None:
    seen: list[str] = []
    lock = threading.Lock()

    def handler(incident: Incident) -> None:
        with lock:
            seen.append(incident.id)

    pool = WorkerPool(handler=handler, workers=2)
    pool.start()
    ids = {(await _submit_new(pool)) for _ in range(5)}
    await _drain(pool)
    await pool.shutdown(grace_seconds=1.0)
    assert set(seen) == ids


async def test_async_handler_is_awaited_on_loop() -> None:
    seen: list[str] = []

    async def handler(incident: Incident) -> None:
        seen.append(incident.id)

    pool = WorkerPool(handler=handler, workers=1)
    pool.start()
    iid = await _submit_new(pool)
    await _drain(pool)
    await pool.shutdown(grace_seconds=1.0)
    assert seen == [iid]


async def test_handler_exception_does_not_kill_worker() -> None:
    processed: list[str] = []

    def handler(incident: Incident) -> None:
        if not processed:
            processed.append("boom")
            raise RuntimeError("handler blew up")
        processed.append(incident.id)

    pool = WorkerPool(handler=handler, workers=1)
    pool.start()
    await _submit_new(pool)
    good = await _submit_new(pool)
    await _drain(pool)
    await pool.shutdown(grace_seconds=1.0)
    assert not pool.workers_alive  # stopped by shutdown, not by the exception
    assert good in processed


# --- lifecycle / health -----------------------------------------------------


async def test_workers_alive_transitions() -> None:
    pool = WorkerPool(handler=lambda _: None)
    before_start = pool.workers_alive
    pool.start()
    after_start = pool.workers_alive
    await pool.shutdown(grace_seconds=1.0)
    after_stop = pool.workers_alive
    assert (before_start, after_start, after_stop) == (False, True, False)


async def test_double_start_raises() -> None:
    pool = WorkerPool(handler=lambda _: None)
    pool.start()
    with pytest.raises(RuntimeError, match="already started"):
        pool.start()
    await pool.shutdown(grace_seconds=1.0)


async def test_queue_fill_ratio() -> None:
    pool = WorkerPool(handler=lambda _: None, queue_size=4)
    assert pool.queue_fill_ratio == 0.0
    await pool.submit(make_incident())
    await pool.submit(make_incident())
    assert pool.queue_fill_ratio == 0.5


# --- graceful shutdown ------------------------------------------------------


async def test_shutdown_drains_backlog() -> None:
    processed: list[str] = []
    lock = threading.Lock()

    def handler(incident: Incident) -> None:
        time.sleep(0.01)
        with lock:
            processed.append(incident.id)

    pool = WorkerPool(handler=handler, workers=2)
    pool.start()
    ids = {(await _submit_new(pool)) for _ in range(6)}
    await pool.shutdown(grace_seconds=5.0)
    assert set(processed) == ids
    assert pool.counters.dropped_shutdown == 0


async def test_shutdown_timeout_drops_and_counts() -> None:
    def slow_handler(_: Incident) -> None:
        time.sleep(0.5)

    pool = WorkerPool(handler=slow_handler, workers=1)
    pool.start()
    # First is picked up and blocks the single worker; the rest stay queued past the grace window.
    for _ in range(3):
        await _submit_new(pool)
    await asyncio.sleep(0.05)  # let the worker pull the first item
    await pool.shutdown(grace_seconds=0.05)
    assert pool.counters.dropped_shutdown == 2


# --- helpers ----------------------------------------------------------------


async def _submit_new(pool: WorkerPool) -> str:
    incident = make_incident()
    assert await pool.submit(incident) is SubmitResult.ACCEPTED
    return incident.id


async def _drain(pool: WorkerPool) -> None:
    await asyncio.wait_for(pool._queue.join(), timeout=2.0)
