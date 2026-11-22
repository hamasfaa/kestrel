import itertools
import json
from pathlib import Path
from typing import Any

from prometheus_client.parser import text_string_to_metric_families

from kestrel.actions.base import ActionContext, ActionResult
from kestrel.actions.isolate import IsolateAction, build_isolate_ops, labels_after_isolate
from kestrel.actions.runner import ActionRunner
from kestrel.k8s.errors import KubernetesError
from kestrel.k8s.gateways import NetworkPolicyInfo, PodSnapshot
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.models.policy import Action, Defaults
from kestrel.obs.metrics import Metrics
from kestrel.selectors import LabelSelector

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


def make_incident() -> Incident:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    return Incident.from_event(FalcoEvent.model_validate(data))


class FakePodGateway:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.ops: list[list[dict[str, Any]]] = []

    def get_pod(self, namespace: str, name: str) -> PodSnapshot | None:  # pragma: no cover
        raise NotImplementedError

    def patch_pod(
        self, namespace: str, name: str, patch: dict[str, Any]
    ) -> None:  # pragma: no cover
        raise NotImplementedError

    def json_patch_pod(self, namespace: str, name: str, ops: list[dict[str, Any]]) -> None:
        if self.error is not None:
            raise self.error
        self.ops.append(ops)

    def delete_pod(self, namespace: str, name: str, uid: str) -> None:  # pragma: no cover
        raise NotImplementedError


class FakeNetpolGateway:
    def __init__(
        self, policies: list[NetworkPolicyInfo] | None = None, ensure_error: Exception | None = None
    ) -> None:
        self.policies = policies or []
        self.ensure_error = ensure_error
        self.ensured: list[str] = []

    def ensure_quarantine_policy(self, namespace: str) -> None:
        if self.ensure_error is not None:
            raise self.ensure_error
        self.ensured.append(namespace)

    def list_policies(self, namespace: str) -> list[NetworkPolicyInfo]:
        return self.policies


class FakeEventRecorder:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, bool]] = []

    def record(self, pod: PodSnapshot, reason: str, message: str, *, warning: bool = False) -> None:
        self.events.append((reason, message, warning))


def snapshot(
    labels: dict[str, str] | None = None, annotations: dict[str, str] | None = None
) -> PodSnapshot:
    return PodSnapshot(
        namespace="vuln-app",
        name="web-0",
        uid="uid-1",
        node_name="node-1",
        labels=labels if labels is not None else {"app": "web"},
        annotations=annotations or {},
        container_ids=frozenset(),
    )


def live_ctx(
    pods: FakePodGateway,
    netpols: FakeNetpolGateway,
    events: FakeEventRecorder,
    *,
    detach: bool = True,
    pod: PodSnapshot | None = None,
) -> ActionContext:
    counter = itertools.count(1)
    defaults = Defaults.model_validate({"isolate": {"detach": detach}})
    return ActionContext(
        incident=make_incident(),
        dry_run=False,
        defaults=defaults,
        policy_rule="r",
        pod_uid="uid-1",
        pod=pod or snapshot(),
        pod_gateway=pods,
        netpol_gateway=netpols,
        events=events,
        clock=lambda: next(counter),
    )


def info(name: str, selector: LabelSelector, has_allow: bool) -> NetworkPolicyInfo:
    return NetworkPolicyInfo(name=name, selector=selector, has_allow_rules=has_allow)


# --- build_isolate_ops ------------------------------------------------------


def test_ops_detach_moves_labels_and_saves_them() -> None:
    pod = snapshot(
        labels={"app": "web", "kestrel.io/flagged": "true"}, annotations={"existing": "x"}
    )
    ops = build_isolate_ops(pod, detach=True)
    assert ops[0] == {"op": "test", "path": "/metadata/uid", "value": "uid-1"}
    kinds = [(o["op"], o["path"]) for o in ops]
    assert ("add", "/metadata/labels/kestrel.io~1quarantine") in kinds
    assert ("remove", "/metadata/labels/app") in kinds  # app label removed
    assert ("remove", "/metadata/labels/kestrel.io~1flagged") not in kinds  # kestrel label kept
    saved = next(o for o in ops if o["path"].endswith("original-labels"))
    assert json.loads(saved["value"]) == {"app": "web"}


def test_ops_detach_creates_annotations_map_when_absent() -> None:
    pod = snapshot(labels={"app": "web"}, annotations={})
    ops = build_isolate_ops(pod, detach=True)
    add = next(o for o in ops if o["path"] == "/metadata/annotations")
    assert json.loads(add["value"]["kestrel.io/original-labels"]) == {"app": "web"}


def test_ops_without_detach_only_adds_quarantine() -> None:
    ops = build_isolate_ops(snapshot(labels={"app": "web"}), detach=False)
    assert not any(o["op"] == "remove" for o in ops)
    assert not any("original-labels" in o["path"] for o in ops)
    assert any(o["path"].endswith("kestrel.io~1quarantine") for o in ops)


def test_ops_when_pod_has_no_labels_creates_map() -> None:
    ops = build_isolate_ops(snapshot(labels={}), detach=True)
    add = next(o for o in ops if o["path"] == "/metadata/labels")
    assert add["value"] == {"kestrel.io/quarantine": "true"}


def test_labels_after_isolate() -> None:
    pod = snapshot(labels={"app": "web", "kestrel.io/flagged": "true"})
    assert labels_after_isolate(pod, detach=True) == {
        "kestrel.io/flagged": "true",
        "kestrel.io/quarantine": "true",
    }
    assert labels_after_isolate(pod, detach=False) == {
        "app": "web",
        "kestrel.io/flagged": "true",
        "kestrel.io/quarantine": "true",
    }


# --- live isolate -----------------------------------------------------------


def test_success_when_no_residual_policy() -> None:
    pods, netpols, events = FakePodGateway(), FakeNetpolGateway([]), FakeEventRecorder()
    outcome = IsolateAction().run(live_ctx(pods, netpols, events), [])
    assert outcome.result is ActionResult.SUCCESS
    assert netpols.ensured == ["vuln-app"]
    assert len(pods.ops) == 1
    assert events.events[0][0] == "KestrelIsolated"
    assert events.events[0][2] is True  # Warning


def test_partial_when_residual_allow_policy_still_selects() -> None:
    # Empty selector selects all pods, including the quarantined one.
    policies = [info("allow-all", LabelSelector(), has_allow=True)]
    pods, netpols, events = FakePodGateway(), FakeNetpolGateway(policies), FakeEventRecorder()
    outcome = IsolateAction().run(live_ctx(pods, netpols, events), [])
    assert outcome.result is ActionResult.PARTIAL
    assert outcome.data["residual"] == "allow-all"
    assert events.events[0][0] == "KestrelIsolationPartial"


def test_quarantine_policy_itself_is_ignored_in_residual() -> None:
    policies = [info("kestrel-quarantine", LabelSelector(), has_allow=False)]
    pods, netpols, events = FakePodGateway(), FakeNetpolGateway(policies), FakeEventRecorder()
    assert IsolateAction().run(live_ctx(pods, netpols, events), []).result is ActionResult.SUCCESS


def test_deny_policy_that_selects_is_not_residual() -> None:
    # Selects the pod but has no allow rules, so it does not count as residual.
    policies = [info("deny-all", LabelSelector(), has_allow=False)]
    pods, netpols, events = FakePodGateway(), FakeNetpolGateway(policies), FakeEventRecorder()
    assert IsolateAction().run(live_ctx(pods, netpols, events), []).result is ActionResult.SUCCESS


def test_ensure_policy_failure_is_failed() -> None:
    pods = FakePodGateway()
    netpols = FakeNetpolGateway(ensure_error=KubernetesError("boom", status=403))
    outcome = IsolateAction().run(live_ctx(pods, netpols, FakeEventRecorder()), [])
    assert outcome.result is ActionResult.FAILED
    assert pods.ops == []  # never patched


def test_patch_failure_is_failed() -> None:
    pods = FakePodGateway(error=KubernetesError("uid mismatch", status=422))
    outcome = IsolateAction().run(live_ctx(pods, FakeNetpolGateway([]), FakeEventRecorder()), [])
    assert outcome.result is ActionResult.FAILED


def test_runner_counts_isolation_partial() -> None:
    policies = [info("allow-all", LabelSelector(), has_allow=True)]
    pods, netpols, events = FakePodGateway(), FakeNetpolGateway(policies), FakeEventRecorder()
    metrics = Metrics()
    ActionRunner(metrics).run(live_ctx(pods, netpols, events), [Action.ISOLATE])
    text = metrics.render()[0].decode()
    value = next(
        s.value
        for fam in text_string_to_metric_families(text)
        for s in fam.samples
        if s.name == "kestrel_isolation_partial_total"
    )
    assert value == 1.0


def test_dry_run_writes_nothing() -> None:
    pods, netpols, events = FakePodGateway(), FakeNetpolGateway([]), FakeEventRecorder()
    ctx = ActionContext(
        incident=make_incident(),
        dry_run=True,
        defaults=Defaults(),
        policy_rule="r",
        pod=snapshot(),
        pod_gateway=pods,
        netpol_gateway=netpols,
        events=events,
    )
    outcome = IsolateAction().run(ctx, [])
    assert outcome.result is ActionResult.DRY_RUN
    assert pods.ops == []
    assert netpols.ensured == []
    assert events.events == []
