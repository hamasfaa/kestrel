import json
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from kestrel.config import Settings
from kestrel.main import create_app
from kestrel.obs.metrics import Metrics

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"
TOKEN = "s3cret"


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


pytestmark = pytest.mark.anyio


class AcceptingSink:
    async def submit(self, incident: Any) -> Any:
        from kestrel.pipeline.sink import SubmitResult

        return SubmitResult.ACCEPTED


def build() -> tuple[Any, Metrics]:
    metrics = Metrics()
    app = create_app(Settings(webhook_token=TOKEN), AcceptingSink(), metrics)
    return app, metrics


async def client(app: Any) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


async def test_metrics_endpoint_serves_exposition() -> None:
    app, _ = build()
    async with await client(app) as c:
        resp = await c.get("/metrics")
    assert resp.status_code == 200
    assert resp.headers["content-type"].startswith("text/plain")
    assert "kestrel_events_received_total" in resp.text


async def test_webhook_counts_requests_and_events() -> None:
    app, _ = build()
    body = json.dumps(json.loads((FIXTURES / "02-sensitive-file.json").read_text()))
    async with await client(app) as c:
        await c.post(
            "/v1/events/falco",
            content=body,
            headers={"X-Kestrel-Token": TOKEN, "content-type": "application/json"},
        )
        await c.post(
            "/v1/events/falco",
            content=body,
            headers={"content-type": "application/json"},  # no token -> 401
        )
        exposition = (await c.get("/metrics")).text

    assert "kestrel_webhook_requests_total" in exposition
    assert 'code="202"' in exposition
    assert 'code="401"' in exposition
    assert "kestrel_events_received_total" in exposition
    assert "kestrel_pipeline_latency_seconds_count" in exposition
