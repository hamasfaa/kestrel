"""The action contract (design section 5.1).

An action takes an `ActionContext` and the outcomes of the actions before it, and returns an
`Outcome`. In dry-run it computes the exact change it would make and returns `DRY_RUN` without any
Kubernetes or network I/O. Live actions use the gateways injected on the context; these are added to
the context as each action's live path lands across Sprint 3.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from pathlib import Path
from typing import ClassVar, Protocol

from kestrel.k8s.gateways import (
    EventRecorder,
    EvidenceSource,
    NetworkPolicyGateway,
    PodGateway,
    PodSnapshot,
)
from kestrel.models.incident import Incident
from kestrel.models.policy import Defaults
from kestrel.notifier import Notifier


class ActionResult(StrEnum):
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"
    DRY_RUN = "dry_run"
    PARTIAL = "partial"


# Results that count as "the prior action got far enough" for a dependent action to proceed.
PROCEEDING_RESULTS = frozenset({ActionResult.SUCCESS, ActionResult.DRY_RUN})


@dataclass(frozen=True)
class Outcome:
    action: str
    result: ActionResult
    detail: str
    started_ns: int
    finished_ns: int
    data: Mapping[str, str] = field(default_factory=dict)


@dataclass(frozen=True)
class ActionContext:
    incident: Incident
    dry_run: bool
    defaults: Defaults
    policy_rule: str
    pod_uid: str | None = None
    # The pod snapshot and gateways are present for live actions (the processor fills them in) and
    # may be None in dry-run, where actions touch nothing.
    pod: PodSnapshot | None = None
    pod_gateway: PodGateway | None = None
    netpol_gateway: NetworkPolicyGateway | None = None
    evidence_source: EvidenceSource | None = None
    evidence_dir: Path | None = None
    events: EventRecorder | None = None
    notifier: Notifier | None = None
    clock: Callable[[], int] = time.time_ns
    # Wall clock for the evidence collection deadline (seconds). Separate from `clock` (ns, outcome
    # timing); injectable so the deadline is deterministic in tests.
    evidence_clock: Callable[[], float] = time.monotonic


class Action(Protocol):
    name: ClassVar[str]

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome: ...


def event_time_rfc3339(incident: Incident) -> str:
    """The event's timestamp as an RFC 3339 string for annotations and audit records."""
    return incident.event.time.isoformat().replace("+00:00", "Z")
