"""The internal unit of work: one Falco event accepted for processing."""

from __future__ import annotations

import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime

from kestrel.models.falco import FalcoEvent


def new_incident_id(now: datetime | None = None) -> str:
    """e.g. 'inc-20261121T041502Z-3f9a1c2e': a UTC timestamp plus random hex."""
    ts = (now or datetime.now(UTC)).strftime("%Y%m%dT%H%M%SZ")
    return f"inc-{ts}-{secrets.token_hex(4)}"


@dataclass(frozen=True)
class Incident:
    id: str
    event: FalcoEvent
    received_ns: int
    namespace: str
    pod: str
    container_id: str | None = field(default=None)

    @classmethod
    def from_event(cls, event: FalcoEvent, received_ns: int | None = None) -> Incident:
        """Build an incident from an event that has pod context (callers must check first)."""
        if event.namespace is None or event.pod is None:
            raise ValueError("event has no pod context")
        return cls(
            id=new_incident_id(),
            event=event,
            received_ns=received_ns if received_ns is not None else time.time_ns(),
            namespace=event.namespace,
            pod=event.pod,
            container_id=event.container_id,
        )
