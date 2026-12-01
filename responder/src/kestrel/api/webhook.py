"""The Falcosidekick webhook endpoint.

The handler does only cheap, in-memory work (authenticate, size-check, parse, validate) and hands
accepted incidents to the sink, so it can return quickly. No Kubernetes or disk I/O happens here.
"""

from __future__ import annotations

import hmac
import json
import logging

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from pydantic import ValidationError

from kestrel.api.middleware import BodyTooLargeError, content_length_exceeds, read_body_limited
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.obs.metrics import Metrics
from kestrel.pipeline.sink import SubmitResult

logger = logging.getLogger(__name__)

router = APIRouter()

_TOKEN_HEADER = "X-Kestrel-Token"  # noqa: S105 # nosec B105  (header name, not a secret)


def _authenticated(request: Request, expected: str) -> bool:
    presented = request.headers.get(_TOKEN_HEADER, "")
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


def _respond(metrics: Metrics, body: dict[str, object], status_code: int) -> JSONResponse:
    metrics.webhook_requests.labels(code=str(status_code)).inc()
    return JSONResponse(body, status_code=status_code)


@router.post("/v1/events/falco")
async def receive_falco_event(request: Request) -> JSONResponse:
    settings = request.app.state.settings
    sink = request.app.state.sink
    metrics: Metrics = request.app.state.metrics

    if not _authenticated(request, settings.resolved_webhook_token()):
        return _respond(metrics, {"status": "unauthorized"}, 401)

    if content_length_exceeds(request, settings.max_body_bytes):
        return _respond(metrics, {"status": "payload_too_large"}, 413)
    try:
        body = await read_body_limited(request, settings.max_body_bytes)
    except BodyTooLargeError:
        return _respond(metrics, {"status": "payload_too_large"}, 413)

    try:
        event = FalcoEvent.model_validate(json.loads(body))
    except (json.JSONDecodeError, UnicodeDecodeError, ValidationError):
        return _respond(metrics, {"status": "invalid_payload"}, 422)

    if not event.has_pod_context:
        logger.info("ignoring event without pod context: rule=%r", event.rule)
        metrics.events_ignored.labels(reason="missing_pod_context").inc()
        return _respond(metrics, {"status": "ignored", "reason": "missing_pod_context"}, 202)

    incident = Incident.from_event(event)
    metrics.events_received.labels(rule=event.rule, priority=event.priority.name).inc()
    metrics.pipeline_latency.labels(rule=event.rule).observe(
        max(0.0, (incident.received_ns - event.time_ns) / 1e9)
    )

    result = await sink.submit(incident)
    if result is SubmitResult.QUEUE_FULL:
        return _respond(metrics, {"status": "queue_full", "incident_id": incident.id}, 503)
    return _respond(metrics, {"status": result.value, "incident_id": incident.id}, 202)
