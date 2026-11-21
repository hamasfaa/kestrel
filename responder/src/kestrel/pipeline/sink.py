"""The boundary between the HTTP layer and incident processing.

The webhook hands accepted incidents to an `EventSink` and returns immediately. The production sink
is the `WorkerPool` (a bounded queue). `NullSink` lets the webhook and models be tested alone.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Protocol

from kestrel.models.incident import Incident


class SubmitResult(StrEnum):
    ACCEPTED = "accepted"
    DUPLICATE = "duplicate"
    QUEUE_FULL = "queue_full"


class EventSink(Protocol):
    async def submit(self, incident: Incident) -> SubmitResult: ...


class NullSink:
    """Accepts everything. Placeholder until the queue exists."""

    async def submit(self, incident: Incident) -> SubmitResult:
        return SubmitResult.ACCEPTED
