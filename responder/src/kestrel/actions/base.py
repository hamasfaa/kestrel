"""The action contract (design section 5.1).

An action takes an `ActionContext` and the outcomes of the actions before it, and returns an
`Outcome`. In this task every action is dry-run only: it computes the exact change it would make and
returns `DRY_RUN` without any Kubernetes or network I/O. The live write paths (and the gateways they
need) land in Sprint 3; calling an action with `dry_run=False` raises until then.
"""

from __future__ import annotations

import time
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field
from enum import StrEnum
from typing import ClassVar, Protocol

from kestrel.models.incident import Incident
from kestrel.models.policy import Defaults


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
    clock: Callable[[], int] = time.time_ns


class Action(Protocol):
    name: ClassVar[str]

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome: ...


def event_time_rfc3339(incident: Incident) -> str:
    """The event's timestamp as an RFC 3339 string for annotations and audit records."""
    return incident.event.time.isoformat().replace("+00:00", "Z")
