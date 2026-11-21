import itertools
import json
import logging
from io import StringIO
from pathlib import Path

from prometheus_client.parser import text_string_to_metric_families

from kestrel.actions.base import ActionContext, ActionResult
from kestrel.actions.runner import ActionRunner
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.models.policy import Action, Defaults
from kestrel.obs.audit import audit_logger
from kestrel.obs.logging import JsonFormatter
from kestrel.obs.metrics import Metrics

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


def make_ctx() -> ActionContext:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    incident = Incident.from_event(FalcoEvent.model_validate(data))
    counter = itertools.count(1)
    return ActionContext(
        incident=incident,
        dry_run=True,
        defaults=Defaults(),
        policy_rule="sensitive-file",
        pod_uid="uid-1",
        clock=lambda: next(counter),
    )


def action_count(exposition: str, action: str, result: str) -> float:
    for family in text_string_to_metric_families(exposition):
        for sample in family.samples:
            if sample.name == "kestrel_actions_total" and sample.labels == {
                "action": action,
                "result": result,
            }:
                return sample.value
    return 0.0


def test_runs_actions_in_order_and_counts_them() -> None:
    metrics = Metrics()
    outcomes = ActionRunner(metrics).run(make_ctx(), [Action.LABEL, Action.NOTIFY])
    assert [o.action for o in outcomes] == ["label", "notify"]
    assert all(o.result is ActionResult.DRY_RUN for o in outcomes)
    exposition = metrics.render()[0].decode()
    assert action_count(exposition, "label", "dry_run") == 1.0
    assert action_count(exposition, "notify", "dry_run") == 1.0


def test_terminate_after_evidence_proceeds() -> None:
    metrics = Metrics()
    outcomes = ActionRunner(metrics).run(make_ctx(), [Action.COLLECT_EVIDENCE, Action.TERMINATE])
    assert outcomes[-1].result is ActionResult.DRY_RUN


def test_emits_one_audit_record_per_action() -> None:
    buffer = StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setFormatter(JsonFormatter())
    audit_logger.addHandler(handler)
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False
    try:
        ActionRunner(Metrics()).run(make_ctx(), [Action.LABEL, Action.NOTIFY])
    finally:
        audit_logger.removeHandler(handler)

    lines = [json.loads(line) for line in buffer.getvalue().splitlines()]
    assert [r["action"] for r in lines] == ["label", "notify"]
    assert all(r["log_type"] == "audit" for r in lines)
    assert all(r["dry_run"] is True for r in lines)
    assert lines[0]["policy_rule"] == "sensitive-file"
    assert lines[0]["event"]["priority"] == "Warning"
    assert lines[0]["latency"]["pipeline_s"] is not None
