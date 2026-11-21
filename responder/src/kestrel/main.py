"""Application factory. Wires settings and the event sink into a FastAPI app."""

from __future__ import annotations

from fastapi import FastAPI

from kestrel.api import health, webhook
from kestrel.config import Settings
from kestrel.pipeline.sink import EventSink, NullSink


def create_app(settings: Settings, sink: EventSink | None = None) -> FastAPI:
    app = FastAPI(title="kestrel-responder", docs_url=None, redoc_url=None)
    app.state.settings = settings
    app.state.sink = sink if sink is not None else NullSink()
    app.include_router(health.router)
    app.include_router(webhook.router)
    return app
