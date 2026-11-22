import json
import logging
from pathlib import Path

import pytest

from kestrel.config import Settings
from kestrel.main import Handler, _log_only_handler, create_app
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.pipeline.worker import WorkerPool

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


pytestmark = pytest.mark.anyio


async def test_lifespan_starts_and_stops_worker_pool() -> None:
    app = create_app(Settings(webhook_token="t"))  # no sink -> app builds a WorkerPool
    async with app.router.lifespan_context(app):
        pool = app.state.sink
        assert isinstance(pool, WorkerPool)
        assert pool.workers_alive
    assert not pool.workers_alive  # drained and stopped on shutdown


async def test_lifespan_builds_pool_from_handler_factory() -> None:
    built: list[bool] = []

    def handler(_: Incident) -> None:  # pragma: no cover - never invoked in this test
        pass

    def factory() -> Handler:
        built.append(True)
        return handler

    app = create_app(Settings(webhook_token="t"), handler_factory=factory)
    async with app.router.lifespan_context(app):
        assert built == [True]  # factory called once at startup
        assert isinstance(app.state.sink, WorkerPool)


async def test_lifespan_noop_when_sink_injected() -> None:
    # With a sink supplied, create_app builds no pool, so the lifespan starts/stops nothing.
    pool = WorkerPool(handler=lambda _: None)
    pool.start()
    app = create_app(Settings(webhook_token="t"), pool)
    async with app.router.lifespan_context(app):
        assert app.state.sink is pool
    assert pool.workers_alive  # lifespan did not touch the injected pool
    await pool.shutdown(grace_seconds=1.0)


async def test_log_only_handler_runs(caplog: pytest.LogCaptureFixture) -> None:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    incident = Incident.from_event(FalcoEvent.model_validate(data))
    with caplog.at_level(logging.INFO, logger="kestrel.main"):
        _log_only_handler(incident)
    assert incident.id in caplog.text
