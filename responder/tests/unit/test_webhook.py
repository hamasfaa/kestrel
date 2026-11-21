import json
from collections.abc import AsyncIterator
from pathlib import Path
from typing import Any

import pytest
from httpx import ASGITransport, AsyncClient

from kestrel.config import Settings
from kestrel.main import create_app
from kestrel.models.incident import Incident
from kestrel.pipeline.sink import EventSink, SubmitResult

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"
TOKEN = "s3cret-token"


def load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text())
    return data


class RecordingSink:
    def __init__(self, result: SubmitResult = SubmitResult.ACCEPTED) -> None:
        self.result = result
        self.submitted: list[Incident] = []

    async def submit(self, incident: Incident) -> SubmitResult:
        self.submitted.append(incident)
        return self.result


def build(sink: EventSink | None = None, max_body_bytes: int = 65536) -> tuple[Any, RecordingSink]:
    recording = sink if isinstance(sink, RecordingSink) else RecordingSink()
    settings = Settings(webhook_token=TOKEN, max_body_bytes=max_body_bytes)
    app = create_app(settings, recording)
    return app, recording


async def _client(app: Any) -> AsyncClient:
    return AsyncClient(transport=ASGITransport(app=app), base_url="http://test")


@pytest.fixture
def anyio_backend() -> str:
    return "asyncio"


pytestmark = pytest.mark.anyio


async def post(app: Any, body: bytes | str, token: str | None = TOKEN) -> Any:
    headers = {"content-type": "application/json"}
    if token is not None:
        headers["X-Kestrel-Token"] = token
    async with await _client(app) as client:
        return await client.post("/v1/events/falco", content=body, headers=headers)


# --- auth -------------------------------------------------------------------


async def test_valid_event_is_accepted() -> None:
    app, sink = build()
    resp = await post(app, json.dumps(load("02-sensitive-file.json")))
    assert resp.status_code == 202
    assert resp.json()["status"] == "accepted"
    assert resp.json()["incident_id"].startswith("inc-")
    assert len(sink.submitted) == 1
    assert sink.submitted[0].namespace == "vuln-app"


async def test_missing_token_is_rejected() -> None:
    app, sink = build()
    resp = await post(app, json.dumps(load("02-sensitive-file.json")), token=None)
    assert resp.status_code == 401
    assert sink.submitted == []


async def test_wrong_token_is_rejected() -> None:
    app, _ = build()
    resp = await post(app, json.dumps(load("02-sensitive-file.json")), token="wrong")
    assert resp.status_code == 401


# --- body size --------------------------------------------------------------


async def test_oversize_body_by_content_length() -> None:
    app, sink = build(max_body_bytes=100)
    big = json.dumps({"x": "y" * 500})
    resp = await post(app, big)
    assert resp.status_code == 413
    assert sink.submitted == []


async def test_oversize_body_without_content_length() -> None:
    app, _ = build(max_body_bytes=100)

    async def gen() -> AsyncIterator[bytes]:
        yield b"x" * 60
        yield b"x" * 60

    headers = {"X-Kestrel-Token": TOKEN, "content-type": "application/json"}
    async with await _client(app) as client:
        resp = await client.post("/v1/events/falco", content=gen(), headers=headers)
    assert resp.status_code == 413


# --- parsing ----------------------------------------------------------------


async def test_malformed_json_is_422() -> None:
    app, _ = build()
    resp = await post(app, "{not json")
    assert resp.status_code == 422


async def test_schema_violation_is_422() -> None:
    app, _ = build()
    resp = await post(app, json.dumps({"rule": "r", "priority": "Warning"}))
    assert resp.status_code == 422


async def test_missing_pod_context_is_ignored() -> None:
    app, sink = build()
    data = load("02-sensitive-file.json")
    data["output_fields"] = {}
    resp = await post(app, json.dumps(data))
    assert resp.status_code == 202
    assert resp.json()["reason"] == "missing_pod_context"
    assert sink.submitted == []


# --- sink results -----------------------------------------------------------


async def test_queue_full_is_503() -> None:
    app, _ = build(sink=RecordingSink(SubmitResult.QUEUE_FULL))
    resp = await post(app, json.dumps(load("02-sensitive-file.json")))
    assert resp.status_code == 503
    assert resp.json()["status"] == "queue_full"


async def test_duplicate_is_202() -> None:
    app, _ = build(sink=RecordingSink(SubmitResult.DUPLICATE))
    resp = await post(app, json.dumps(load("02-sensitive-file.json")))
    assert resp.status_code == 202
    assert resp.json()["status"] == "duplicate"


async def test_healthz() -> None:
    app, _ = build()
    async with await _client(app) as client:
        resp = await client.get("/healthz")
    assert resp.status_code == 200
