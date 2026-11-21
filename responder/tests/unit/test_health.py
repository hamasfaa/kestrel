import json
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from kestrel.config import Settings
from kestrel.main import create_app
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.pipeline.worker import WorkerPool

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


def make_incident() -> Incident:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    return Incident.from_event(FalcoEvent.model_validate(data))


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


pytestmark = pytest.mark.anyio


def app_with(pool: WorkerPool) -> Any:
    # Passing a sink makes create_app skip lifespan management, so the test drives start/shutdown.
    return create_app(Settings(webhook_token="t"), pool)


async def get(app: Any, path: str) -> Any:
    transport = ASGITransport(app=app)
    async with AsyncClient(transport=transport, base_url="http://test") as client:
        return await client.get(path)


async def test_healthz_ok_without_pool() -> None:
    # A plain sink (no workers_alive attribute) is always considered live.
    app = create_app(Settings(webhook_token="t"), _PlainSink())
    resp = await get(app, "/healthz")
    assert resp.status_code == 200
    assert resp.json()["status"] == "ok"


async def test_healthz_503_when_workers_down() -> None:
    pool = WorkerPool(handler=lambda _: None)  # never started -> no live workers
    resp = await get(app_with(pool), "/healthz")
    assert resp.status_code == 503
    assert resp.json()["reason"] == "workers_down"


async def test_healthz_ok_when_workers_running() -> None:
    pool = WorkerPool(handler=lambda _: None)
    pool.start()
    try:
        resp = await get(app_with(pool), "/healthz")
        assert resp.status_code == 200
    finally:
        await pool.shutdown(grace_seconds=1.0)


async def test_readyz_ready_when_running_and_empty() -> None:
    pool = WorkerPool(handler=lambda _: None)
    pool.start()
    try:
        resp = await get(app_with(pool), "/readyz")
        assert resp.status_code == 200
        assert resp.json()["status"] == "ready"
    finally:
        await pool.shutdown(grace_seconds=1.0)


async def test_readyz_503_while_shutting_down() -> None:
    pool = WorkerPool(handler=lambda _: None)
    pool.start()
    await pool.shutdown(grace_seconds=1.0)
    resp = await get(app_with(pool), "/readyz")
    assert resp.status_code == 503
    failing = resp.json()["failing"]
    assert "shutting_down" in failing


async def test_readyz_503_when_queue_saturated() -> None:
    pool = WorkerPool(handler=lambda _: None, queue_size=10)
    # Fill to 90% without workers running so items stay queued.
    for _ in range(9):
        await pool.submit(make_incident())
    resp = await get(app_with(pool), "/readyz")
    assert resp.status_code == 503
    assert "queue_saturated" in resp.json()["failing"]


class _PlainSink:
    async def submit(self, incident: Any) -> Any:
        from kestrel.pipeline.sink import SubmitResult

        return SubmitResult.ACCEPTED
