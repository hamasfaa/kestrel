"""Application factory. Wires settings and the event sink into a FastAPI app.

When no sink is supplied the app builds a `WorkerPool` at startup and manages its lifecycle through
the FastAPI lifespan: the consumer tasks start on boot and drain gracefully on shutdown (SIGTERM
under uvicorn triggers the same path). The pool's handler comes from `handler_factory`, called at
startup so the live processor (which needs the in-cluster Kubernetes client) is built only when the
app actually runs; without one the app falls back to a log-only handler. Tests inject their own sink
and skip all of this.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager

from fastapi import FastAPI

from kestrel.api import health, metrics, webhook
from kestrel.config import Settings
from kestrel.models.incident import Incident
from kestrel.obs.metrics import Metrics
from kestrel.pipeline.sink import EventSink
from kestrel.pipeline.worker import WorkerPool

logger = logging.getLogger(__name__)

Handler = Callable[[Incident], None]


def _log_only_handler(incident: Incident) -> None:
    """Fallback processing when no handler factory is supplied (e.g. local runs, no cluster)."""
    logger.info(
        "incident %s: rule=%r priority=%s ns=%s pod=%s (no action pipeline wired)",
        incident.id,
        incident.event.rule,
        incident.event.priority.name,
        incident.namespace,
        incident.pod,
    )


def create_app(
    settings: Settings,
    sink: EventSink | None = None,
    metrics_registry: Metrics | None = None,
    handler_factory: Callable[[], Handler] | None = None,
) -> FastAPI:
    app_metrics = metrics_registry if metrics_registry is not None else Metrics()
    build_pool = sink is None

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        pool: WorkerPool | None = None
        if build_pool:
            handler = handler_factory() if handler_factory is not None else _log_only_handler
            pool = WorkerPool(
                handler=handler, queue_size=settings.queue_size, workers=settings.workers
            )
            app.state.sink = pool
            pool.start()
        try:
            yield
        finally:
            if pool is not None:
                await pool.shutdown(settings.shutdown_grace_seconds)

    app = FastAPI(title="kestrel-responder", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.settings = settings
    app.state.sink = sink
    app.state.metrics = app_metrics
    app.include_router(health.router)
    app.include_router(webhook.router)
    app.include_router(metrics.router)
    return app
