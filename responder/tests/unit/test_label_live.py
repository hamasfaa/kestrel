import itertools
import json
from pathlib import Path
from typing import Any

from kestrel.actions.base import ActionContext, ActionResult
from kestrel.actions.label import LabelAction, merge_incident_ids
from kestrel.k8s.errors import KubernetesError
from kestrel.k8s.gateways import PodSnapshot
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.models.policy import Defaults

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


def make_incident() -> Incident:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    return Incident.from_event(FalcoEvent.model_validate(data))


class FakePodGateway:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.patches: list[tuple[str, str, dict[str, Any]]] = []

    def get_pod(self, namespace: str, name: str) -> PodSnapshot | None:  # pragma: no cover
        raise NotImplementedError

    def patch_pod(self, namespace: str, name: str, patch: dict[str, Any]) -> None:
        if self.error is not None:
            raise self.error
        self.patches.append((namespace, name, patch))

    def json_patch_pod(
        self, namespace: str, name: str, ops: list[dict[str, Any]]
    ) -> None:  # pragma: no cover
        raise NotImplementedError

    def delete_pod(self, namespace: str, name: str, uid: str) -> None:  # pragma: no cover
        raise NotImplementedError


class FakeEventRecorder:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, bool]] = []

    def record(self, pod: PodSnapshot, reason: str, message: str, *, warning: bool = False) -> None:
        self.events.append((reason, message, warning))


def snapshot(annotations: dict[str, str] | None = None) -> PodSnapshot:
    return PodSnapshot(
        namespace="vuln-app",
        name="web-0",
        uid="uid-1",
        node_name="node-1",
        labels={"app": "web"},
        annotations=annotations or {},
        container_ids=frozenset(),
    )


def live_ctx(
    gateway: FakePodGateway,
    events: FakeEventRecorder,
    annotations: dict[str, str] | None = None,
) -> ActionContext:
    counter = itertools.count(1)
    return ActionContext(
        incident=make_incident(),
        dry_run=False,
        defaults=Defaults(),
        policy_rule="sensitive-file",
        pod_uid="uid-1",
        pod=snapshot(annotations),
        pod_gateway=gateway,
        events=events,
        clock=lambda: next(counter),
    )


# --- merge_incident_ids -----------------------------------------------------


def test_merge_appends_new_id() -> None:
    assert merge_incident_ids("inc-a", "inc-b") == "inc-a,inc-b"


def test_merge_is_idempotent() -> None:
    assert merge_incident_ids("inc-a,inc-b", "inc-b") == "inc-a,inc-b"


def test_merge_from_empty() -> None:
    assert merge_incident_ids(None, "inc-a") == "inc-a"
    assert merge_incident_ids("", "inc-a") == "inc-a"


def test_merge_caps_history_keeping_newest() -> None:
    existing = ",".join(f"inc-{i}" for i in range(10))
    merged = merge_incident_ids(existing, "inc-new")
    ids = merged.split(",")
    assert len(ids) == 10
    assert ids[-1] == "inc-new"
    assert "inc-0" not in ids  # oldest dropped


# --- live LabelAction -------------------------------------------------------


def test_live_patches_pod_and_records_event() -> None:
    gateway, events = FakePodGateway(), FakeEventRecorder()
    ctx = live_ctx(gateway, events)
    outcome = LabelAction().run(ctx, [])
    assert outcome.result is ActionResult.SUCCESS

    _, _, patch = gateway.patches[0]
    assert patch["metadata"]["labels"] == {"kestrel.io/flagged": "true"}
    assert patch["metadata"]["annotations"]["kestrel.io/incident-id"] == ctx.incident.id
    assert "kestrel.io/quarantine" not in patch["metadata"]["labels"]

    assert len(events.events) == 1
    reason, _, warning = events.events[0]
    assert reason == "KestrelFlagged"
    assert warning is False


def test_live_appends_to_existing_incident_history() -> None:
    gateway, events = FakePodGateway(), FakeEventRecorder()
    ctx = live_ctx(gateway, events, annotations={"kestrel.io/incident-id": "inc-old"})
    outcome = LabelAction().run(ctx, [])
    ids = outcome.data["incident_ids"].split(",")
    assert ids == ["inc-old", ctx.incident.id]


def test_live_is_idempotent_when_incident_already_present() -> None:
    gateway, events = FakePodGateway(), FakeEventRecorder()
    ctx = live_ctx(gateway, events)
    assert ctx.pod is not None
    # The pod already lists this exact incident; the history must not grow or duplicate.
    ctx.pod.annotations["kestrel.io/incident-id"] = f"inc-old,{ctx.incident.id}"
    outcome = LabelAction().run(ctx, [])
    assert outcome.data["incident_ids"] == f"inc-old,{ctx.incident.id}"


def test_live_patch_failure_returns_failed_and_no_event() -> None:
    gateway = FakePodGateway(error=KubernetesError("boom", status=409))
    events = FakeEventRecorder()
    outcome = LabelAction().run(live_ctx(gateway, events), [])
    assert outcome.result is ActionResult.FAILED
    assert "patch failed" in outcome.detail
    assert events.events == []


def test_dry_run_still_writes_nothing() -> None:
    gateway, events = FakePodGateway(), FakeEventRecorder()
    ctx = ActionContext(
        incident=make_incident(),
        dry_run=True,
        defaults=Defaults(),
        policy_rule="r",
        pod=snapshot(),
        pod_gateway=gateway,
        events=events,
    )
    outcome = LabelAction().run(ctx, [])
    assert outcome.result is ActionResult.DRY_RUN
    assert gateway.patches == []
    assert events.events == []
