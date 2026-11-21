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
from kestrel.pipeline.sink import SubmitResult

logger = logging.getLogger(__name__)

router = APIRouter()

_TOKEN_HEADER = "X-Kestrel-Token"  # noqa: S105  (header name, not a secret)


def _authenticated(request: Request, expected: str) -> bool:
    presented = request.headers.get(_TOKEN_HEADER, "")
    return hmac.compare_digest(presented.encode("utf-8"), expected.encode("utf-8"))


@router.post("/v1/events/falco")
async def receive_falco_event(request: Request) -> JSONResponse:
    settings = request.app.state.settings
    sink = request.app.state.sink

    if not _authenticated(request, settings.resolved_webhook_token()):
        return JSONResponse({"status": "unauthorized"}, status_code=401)

    if content_length_exceeds(request, settings.max_body_bytes):
        return JSONResponse({"status": "payload_too_large"}, status_code=413)
    try:
        body = await read_body_limited(request, settings.max_body_bytes)
    except BodyTooLargeError:
        return JSONResponse({"status": "payload_too_large"}, status_code=413)

    try:
        event = FalcoEvent.model_validate(json.loads(body))
    except (json.JSONDecodeError, UnicodeDecodeError, ValidationError):
        return JSONResponse({"status": "invalid_payload"}, status_code=422)

    if not event.has_pod_context:
        logger.info("ignoring event without pod context: rule=%r", event.rule)
        return JSONResponse({"status": "ignored", "reason": "missing_pod_context"}, status_code=202)

    incident = Incident.from_event(event)
    result = await sink.submit(incident)
    if result is SubmitResult.QUEUE_FULL:
        return JSONResponse({"status": "queue_full", "incident_id": incident.id}, status_code=503)
    return JSONResponse({"status": result.value, "incident_id": incident.id}, status_code=202)
