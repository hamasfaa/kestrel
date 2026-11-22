import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from prometheus_client.parser import text_string_to_metric_families

from kestrel.actions.base import ActionContext, ActionResult, Outcome
from kestrel.config import Settings
from kestrel.k8s.gateways import PodSnapshot
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.models.policy import Action, ResponsePolicy
from kestrel.obs.metrics import Metrics
from kestrel.pipeline.dedup import Deduplicator
from kestrel.pipeline.processor import Processor
from kestrel.pipeline.ratelimit import TokenBucket

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"
FULL_CID = "7aab4278ede4" + "a" * 52  # 64-hex id the fixture's short container.id prefixes


def make_incident(*, rule: str | None = None, namespace: str | None = None) -> Incident:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    if rule is not None:
        data["rule"] = rule
    if namespace is not None:
        data["output_fields"]["k8s.ns.name"] = namespace
    return Incident.from_event(FalcoEvent.model_validate(data))


def make_policy(
    *,
    dry_run: bool = True,
    on_partial: str = "continue",
    actions: tuple[str, ...] = ("label", "notify"),
    match_rule: str = "Read sensitive file untrusted",
    rule_dry_run: bool = False,
    capacity: int = 10,
) -> ResponsePolicy:
    return ResponsePolicy.model_validate(
        {
            "apiVersion": "kestrel.io/v1alpha1",
            "kind": "ResponsePolicy",
            "defaults": {
                "dryRun": dry_run,
                "rateLimit": {"capacity": capacity, "refillPerMinute": capacity},
                "isolate": {"onPartial": on_partial},
            },
            "rules": [
                {
                    "name": "sensitive-file-read",
                    "match": {"rules": [match_rule]},
                    "actions": list(actions),
                    "dryRun": rule_dry_run,
                }
            ],
        }
    )


def settings(*, targets: str = "vuln-app", force_dry_run: bool = False) -> Settings:
    return Settings(webhook_token="t", target_namespaces=targets, force_dry_run=force_dry_run)


def snap(container_ids: frozenset[str] = frozenset({FULL_CID})) -> PodSnapshot:
    return PodSnapshot(
        namespace="vuln-app",
        name="vulnerable-app-5686876b9f-s6ltm",
        uid="uid-1",
        node_name="node-1",
        labels={},
        annotations={},
        container_ids=container_ids,
    )


class FakePods:
    def __init__(self, pod: PodSnapshot | None) -> None:
        self.pod = pod
        self.lookups: list[tuple[str, str]] = []

    def get_pod(self, namespace: str, name: str) -> PodSnapshot | None:
        self.lookups.append((namespace, name))
        return self.pod

    def patch_pod(self, namespace: str, name: str, patch: Any) -> None:  # pragma: no cover
        raise NotImplementedError

    def json_patch_pod(self, namespace: str, name: str, ops: Any) -> None:  # pragma: no cover
        raise NotImplementedError

    def delete_pod(self, namespace: str, name: str, uid: str) -> None:  # pragma: no cover
        raise NotImplementedError


class FakeNetpol:
    def ensure_quarantine_policy(self, namespace: str) -> None:  # pragma: no cover
        raise NotImplementedError

    def list_policies(self, namespace: str) -> list[Any]:  # pragma: no cover
        raise NotImplementedError


class FakeEvidence:
    def get_pod_manifest(self, namespace: str, name: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    def list_pod_events(self, namespace: str, pod: str, uid: str) -> Any:  # pragma: no cover
        raise NotImplementedError

    def read_log(  # pragma: no cover
        self, namespace: str, pod: str, container: str, **kw: Any
    ) -> str:
        raise NotImplementedError


class FakeEvents:
    def record(self, pod: Any, reason: str, message: str, *, warning: bool = False) -> None:
        pass


class FakeNotifier:
    def post(self, content: str) -> None:  # pragma: no cover
        pass


class FakeRunner:
    def __init__(self, returns: list[list[Outcome]] | None = None) -> None:
        self.calls: list[tuple[list[Action], list[Outcome]]] = []
        self.contexts: list[ActionContext] = []
        self._returns = list(returns or [])

    def run(
        self, ctx: ActionContext, actions: Sequence[Action], seed: Sequence[Outcome] = ()
    ) -> list[Outcome]:
        self.calls.append((list(actions), list(seed)))
        self.contexts.append(ctx)
        if self._returns:
            return self._returns.pop(0)
        return [Outcome(a.value, ActionResult.DRY_RUN, "", 1, 2) for a in actions]


def make_processor(
    *,
    policy: ResponsePolicy | None = None,
    pods: FakePods | None = None,
    metrics: Metrics | None = None,
    settings_: Settings | None = None,
    runner: FakeRunner | None = None,
    rate_limiter: TokenBucket | None = None,
    deduplicator: Deduplicator | None = None,
) -> Processor:
    return Processor(
        settings=settings_ or settings(),
        policy=policy or make_policy(),
        metrics=metrics or Metrics(),
        pod_gateway=pods or FakePods(snap()),
        netpol_gateway=FakeNetpol(),
        evidence_source=FakeEvidence(),
        events=FakeEvents(),
        notifier=FakeNotifier(),
        runner=runner,
        rate_limiter=rate_limiter,
        deduplicator=deduplicator,
        clock=lambda: 1,
        evidence_clock=lambda: 1.0,
    )


def counter(metrics: Metrics, name: str, **labels: str) -> float:
    text = metrics.render()[0].decode("utf-8")
    for family in text_string_to_metric_families(text):
        for sample in family.samples:
            if sample.name == name and all(sample.labels.get(k) == v for k, v in labels.items()):
                return sample.value
    return 0.0


def test_happy_path_runs_actions_with_default_dependencies() -> None:
    # No injected runner/dedup/rate/locks: exercises the real ActionRunner and default construction.
    metrics = Metrics()
    make_processor(metrics=metrics).handle(make_incident())
    assert counter(metrics, "kestrel_actions_total", action="label", result="dry_run") == 1.0
    assert counter(metrics, "kestrel_actions_total", action="notify", result="dry_run") == 1.0


def test_duplicate_is_dropped() -> None:
    metrics = Metrics()
    runner = FakeRunner()
    proc = make_processor(metrics=metrics, runner=runner)
    proc.handle(make_incident())
    proc.handle(make_incident())  # same (rule, ns, pod) within the window
    assert len(runner.calls) == 1
    rule = "Read sensitive file untrusted"
    assert counter(metrics, "kestrel_events_deduplicated_total", rule=rule) == 1.0


def test_protected_namespace_is_ignored_before_lookup() -> None:
    metrics = Metrics()
    pods = FakePods(snap())
    runner = FakeRunner()
    make_processor(metrics=metrics, pods=pods, runner=runner).handle(
        make_incident(namespace="kube-system")
    )
    assert runner.calls == []
    assert pods.lookups == []  # rejected before the per-pod lock / lookup
    assert counter(metrics, "kestrel_events_ignored_total", reason="protected_namespace") == 1.0


def test_untargeted_namespace_is_ignored() -> None:
    metrics = Metrics()
    runner = FakeRunner()
    make_processor(metrics=metrics, runner=runner, settings_=settings(targets="other")).handle(
        make_incident()
    )
    assert runner.calls == []
    assert counter(metrics, "kestrel_events_ignored_total", reason="namespace_not_targeted") == 1.0


def test_no_policy_match_is_ignored() -> None:
    metrics = Metrics()
    runner = FakeRunner()
    make_processor(
        metrics=metrics, runner=runner, policy=make_policy(match_rule="Some Other Rule")
    ).handle(make_incident())
    assert runner.calls == []
    assert counter(metrics, "kestrel_events_ignored_total", reason="no_policy_match") == 1.0


def test_rate_limited_is_ignored() -> None:
    metrics = Metrics()
    runner = FakeRunner()
    # One token, no refill (frozen clock), dedup window 0 so distinct pods are not deduped.
    bucket = TokenBucket(1, 1, clock=lambda: 0.0)
    proc = make_processor(
        metrics=metrics,
        runner=runner,
        rate_limiter=bucket,
        deduplicator=Deduplicator(0.0),
    )
    proc.handle(make_incident())
    proc.handle(make_incident())  # same key but window 0 -> not a duplicate; bucket empty now
    assert len(runner.calls) == 1
    assert counter(metrics, "kestrel_events_ignored_total", reason="rate_limited") == 1.0


def test_pod_not_found_is_ignored() -> None:
    metrics = Metrics()
    runner = FakeRunner()
    make_processor(metrics=metrics, runner=runner, pods=FakePods(None)).handle(make_incident())
    assert runner.calls == []
    assert counter(metrics, "kestrel_events_ignored_total", reason="pod_not_found") == 1.0


def test_container_mismatch_is_ignored() -> None:
    metrics = Metrics()
    runner = FakeRunner()
    other = snap(container_ids=frozenset({"ffff" + "0" * 60}))
    make_processor(metrics=metrics, runner=runner, pods=FakePods(other)).handle(make_incident())
    assert runner.calls == []
    assert counter(metrics, "kestrel_events_ignored_total", reason="container_mismatch") == 1.0


def test_force_dry_run_overrides_live_policy() -> None:
    runner = FakeRunner()
    make_processor(
        runner=runner, policy=make_policy(dry_run=False), settings_=settings(force_dry_run=True)
    ).handle(make_incident())
    assert runner.contexts[0].dry_run is True


def test_live_when_no_layer_forces_dry_run() -> None:
    runner = FakeRunner()
    make_processor(runner=runner, policy=make_policy(dry_run=False)).handle(make_incident())
    assert runner.contexts[0].dry_run is False


def test_rule_dry_run_forces_dry_run_on() -> None:
    runner = FakeRunner()
    make_processor(runner=runner, policy=make_policy(dry_run=False, rule_dry_run=True)).handle(
        make_incident()
    )
    assert runner.contexts[0].dry_run is True


def _partial(action: str) -> Outcome:
    return Outcome(action, ActionResult.PARTIAL, "residual", 1, 2)


def test_partial_isolate_escalates_to_terminate() -> None:
    terminated = Outcome("terminate", ActionResult.SUCCESS, "", 3, 4)
    runner = FakeRunner(returns=[[_partial("isolate")], [terminated]])
    make_processor(
        runner=runner,
        policy=make_policy(on_partial="terminate", actions=("isolate", "collect_evidence")),
    ).handle(make_incident())
    assert len(runner.calls) == 2
    escalation_actions, seed = runner.calls[1]
    assert escalation_actions == [Action.TERMINATE]
    assert seed == [_partial("isolate")]  # terminate sees the main outcomes as prior


def test_partial_isolate_does_not_escalate_when_on_partial_continue() -> None:
    runner = FakeRunner(returns=[[_partial("isolate")]])
    make_processor(
        runner=runner, policy=make_policy(on_partial="continue", actions=("isolate",))
    ).handle(make_incident())
    assert len(runner.calls) == 1


def test_no_escalation_when_terminate_already_ran() -> None:
    outcomes = [_partial("isolate"), Outcome("terminate", ActionResult.SUCCESS, "", 3, 4)]
    runner = FakeRunner(returns=[outcomes])
    policy = make_policy(
        on_partial="terminate", actions=("isolate", "collect_evidence", "terminate")
    )
    make_processor(runner=runner, policy=policy).handle(make_incident())
    assert len(runner.calls) == 1  # terminate already present -> no second run


def test_no_escalation_when_isolate_not_partial() -> None:
    runner = FakeRunner(returns=[[Outcome("isolate", ActionResult.SUCCESS, "", 1, 2)]])
    make_processor(
        runner=runner, policy=make_policy(on_partial="terminate", actions=("isolate",))
    ).handle(make_incident())
    assert len(runner.calls) == 1
