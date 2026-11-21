"""The asynchronous worker pool: a bounded queue drained by a fixed set of consumer tasks.

The webhook stays on the event loop and only enqueues (ADR-0004). Each consumer takes one incident
and runs the (synchronous) handler in a thread via ``asyncio.to_thread``, so Kubernetes and disk I/O
never block the loop. The real handler arrives in later tasks; here it is injected.

Shutdown drains in order (FR-ING-07): new submissions are refused, in-flight and queued incidents
finish within a grace period, and whatever is still queued when the grace runs out is counted as
dropped rather than processed.
"""

from __future__ import annotations

import asyncio
import logging
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from kestrel.models.incident import Incident
from kestrel.pipeline.sink import SubmitResult

logger = logging.getLogger(__name__)

# A handler takes one incident and processes it to completion. It runs in a worker thread, so it is
# written as ordinary blocking code. Returning an awaitable is allowed for tests and future async
# handlers; the pool awaits it on the loop instead of offloading.
IncidentHandler = Callable[[Incident], None] | Callable[[Incident], Awaitable[None]]


@dataclass
class Counters:
    """Drop counters. S2-07 exposes these through Prometheus; for now they are plain integers."""

    dropped_queue_full: int = 0
    dropped_shutdown: int = 0


@dataclass
class WorkerPool:
    """Bounded ``asyncio.Queue`` plus a fixed set of consumer tasks. Implements ``EventSink``."""

    handler: IncidentHandler
    queue_size: int = 256
    workers: int = 4
    counters: Counters = field(default_factory=Counters)

    def __post_init__(self) -> None:
        # Guard the invariants the fill ratio and a bounded queue rely on. asyncio.Queue treats
        # maxsize <= 0 as unbounded, which would silently defeat the backpressure this pool is for.
        if self.queue_size < 1:
            raise ValueError("queue_size must be >= 1")
        if self.workers < 1:
            raise ValueError("workers must be >= 1")
        self._queue: asyncio.Queue[Incident] = asyncio.Queue(maxsize=self.queue_size)
        self._tasks: list[asyncio.Task[None]] = []
        self._shutting_down = False

    # --- lifecycle ----------------------------------------------------------

    def start(self) -> None:
        """Spawn the consumer tasks. Must run inside a running event loop (the app lifespan)."""
        if self._tasks:
            raise RuntimeError("worker pool already started")
        self._tasks = [
            asyncio.create_task(self._consume(i), name=f"kestrel-worker-{i}")
            for i in range(self.workers)
        ]
        logger.info("worker pool started: %d workers, queue size %d", self.workers, self.queue_size)

    async def shutdown(self, grace_seconds: float) -> None:
        """Stop accepting, let the backlog drain within ``grace_seconds``, then cancel and tally."""
        self._shutting_down = True
        try:
            await asyncio.wait_for(self._queue.join(), timeout=grace_seconds)
        except TimeoutError:
            dropped = self._queue.qsize()
            self.counters.dropped_shutdown += dropped
            logger.warning(
                "shutdown grace (%.1fs) exceeded; dropped %d queued", grace_seconds, dropped
            )
        for task in self._tasks:
            task.cancel()
        await asyncio.gather(*self._tasks, return_exceptions=True)
        self._tasks = []
        logger.info("worker pool stopped")

    # --- sink interface -----------------------------------------------------

    async def submit(self, incident: Incident) -> SubmitResult:
        if self._shutting_down:
            return SubmitResult.QUEUE_FULL
        try:
            self._queue.put_nowait(incident)
        except asyncio.QueueFull:
            self.counters.dropped_queue_full += 1
            logger.warning("queue full; dropping incident %s", incident.id)
            return SubmitResult.QUEUE_FULL
        return SubmitResult.ACCEPTED

    # --- health -------------------------------------------------------------

    @property
    def workers_alive(self) -> bool:
        return bool(self._tasks) and not any(task.done() for task in self._tasks)

    @property
    def is_shutting_down(self) -> bool:
        return self._shutting_down

    @property
    def queue_fill_ratio(self) -> float:
        return self._queue.qsize() / self.queue_size

    # --- internals ----------------------------------------------------------

    async def _consume(self, worker_id: int) -> None:
        while True:
            incident = await self._queue.get()
            try:
                await self._run_handler(incident)
            except Exception:  # one bad incident must not kill the worker
                logger.exception(
                    "worker %d: handler failed for incident %s", worker_id, incident.id
                )
            finally:
                self._queue.task_done()

    async def _run_handler(self, incident: Incident) -> None:
        if asyncio.iscoroutinefunction(self.handler):
            await self.handler(incident)
        else:
            await asyncio.to_thread(self.handler, incident)
