import itertools
import json
from pathlib import Path
from typing import Any

from kestrel.actions.base import ActionContext, ActionResult, Outcome
from kestrel.actions.terminate import TerminateAction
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
        self.deleted: list[tuple[str, str, str]] = []

    def get_pod(self, namespace: str, name: str) -> PodSnapshot | None:  # pragma: no cover
        raise NotImplementedError

    def patch_pod(
        self, namespace: str, name: str, patch: dict[str, Any]
    ) -> None:  # pragma: no cover
        raise NotImplementedError

    def json_patch_pod(
        self, namespace: str, name: str, ops: list[dict[str, Any]]
    ) -> None:  # pragma: no cover
        raise NotImplementedError

    def delete_pod(self, namespace: str, name: str, uid: str) -> None:
        self.deleted.append((namespace, name, uid))
        if self.error is not None:
            raise self.error


class FakeEventRecorder:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, bool]] = []

    def record(self, pod: PodSnapshot, reason: str, message: str, *, warning: bool = False) -> None:
        self.events.append((reason, message, warning))


def snapshot() -> PodSnapshot:
    return PodSnapshot(
        namespace="vuln-app",
        name="web-0",
        uid="uid-1",
        node_name="node-1",
        labels={"app": "web"},
        annotations={},
        container_ids=frozenset(),
    )


def live_ctx(pods: FakePodGateway, events: FakeEventRecorder) -> ActionContext:
    counter = itertools.count(1)
    return ActionContext(
        incident=make_incident(),
        dry_run=False,
        defaults=Defaults(),
        policy_rule="r",
        pod_uid="uid-1",
        pod=snapshot(),
        pod_gateway=pods,
        events=events,
        clock=lambda: next(counter),
    )


def _evidence_ok() -> list[Outcome]:
    return [Outcome("collect_evidence", ActionResult.SUCCESS, "collected", 1, 2)]


def test_deletes_pod_with_recorded_uid_and_emits_event() -> None:
    pods, events = FakePodGateway(), FakeEventRecorder()
    ctx = live_ctx(pods, events)
    outcome = TerminateAction().run(ctx, _evidence_ok())

    assert outcome.result is ActionResult.SUCCESS
    # DELETE targets the incident's pod, pinned to the recorded UID (the precondition).
    assert pods.deleted == [(ctx.incident.namespace, ctx.incident.pod, "uid-1")]
    reason, message, warning = events.events[0]
    assert reason == "KestrelTerminated"
    assert warning is True
    assert "uid uid-1" in message


def test_uid_mismatch_is_skipped_as_pod_replaced() -> None:
    pods = FakePodGateway(error=KubernetesError("conflict", status=409))
    events = FakeEventRecorder()
    outcome = TerminateAction().run(live_ctx(pods, events), _evidence_ok())

    assert outcome.result is ActionResult.SKIPPED
    assert outcome.detail == "pod_replaced"
    assert events.events == []  # nothing was deleted, so no event


def test_missing_pod_is_skipped_as_not_found() -> None:
    pods = FakePodGateway(error=KubernetesError("gone", status=404))
    outcome = TerminateAction().run(live_ctx(pods, FakeEventRecorder()), _evidence_ok())

    assert outcome.result is ActionResult.SKIPPED
    assert outcome.detail == "pod_not_found"


def test_other_api_error_is_failed() -> None:
    pods = FakePodGateway(error=KubernetesError("boom", status=500))
    outcome = TerminateAction().run(live_ctx(pods, FakeEventRecorder()), _evidence_ok())

    assert outcome.result is ActionResult.FAILED
    assert "terminate failed" in outcome.detail


def test_live_without_evidence_is_skipped_before_any_delete() -> None:
    pods, events = FakePodGateway(), FakeEventRecorder()
    outcome = TerminateAction().run(live_ctx(pods, events), [])

    assert outcome.result is ActionResult.SKIPPED
    assert outcome.detail == "evidence_unavailable"
    assert pods.deleted == []  # the dependency gate runs before touching the cluster
