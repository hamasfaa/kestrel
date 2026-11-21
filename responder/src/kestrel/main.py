"""Application factory. Wires settings and the event sink into a FastAPI app.

When no sink is supplied the app builds a `WorkerPool` and manages its lifecycle through the FastAPI
lifespan: the consumer tasks start on boot and drain gracefully on shutdown (SIGTERM under uvicorn
triggers the same path). Tests inject their own sink and skip this.
"""

from __future__ import annotations

import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from kestrel.api import health, metrics, webhook
from kestrel.config import Settings
from kestrel.models.incident import Incident
from kestrel.obs.metrics import Metrics
from kestrel.pipeline.sink import EventSink
from kestrel.pipeline.worker import WorkerPool

logger = logging.getLogger(__name__)


def _log_only_handler(incident: Incident) -> None:
    """Placeholder processing until the policy/action pipeline lands (S2-05..08)."""
    logger.info(
        "incident %s: rule=%r priority=%s ns=%s pod=%s (no action pipeline yet)",
        incident.id,
        incident.event.rule,
        incident.event.priority.name,
        incident.namespace,
        incident.pod,
    )


def create_app(
    settings: Settings, sink: EventSink | None = None, metrics_registry: Metrics | None = None
) -> FastAPI:
    app_metrics = metrics_registry if metrics_registry is not None else Metrics()
    pool = (
        WorkerPool(
            handler=_log_only_handler,
            queue_size=settings.queue_size,
            workers=settings.workers,
        )
        if sink is None
        else None
    )

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        if pool is not None:
            pool.start()
        try:
            yield
        finally:
            if pool is not None:
                await pool.shutdown(settings.shutdown_grace_seconds)

    app = FastAPI(title="kestrel-responder", docs_url=None, redoc_url=None, lifespan=lifespan)
    app.state.settings = settings
    app.state.sink = sink if sink is not None else pool
    app.state.metrics = app_metrics
    app.include_router(health.router)
    app.include_router(webhook.router)
    app.include_router(metrics.router)
    return app
