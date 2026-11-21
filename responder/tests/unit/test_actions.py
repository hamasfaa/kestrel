import itertools
import json
from pathlib import Path

from kestrel.actions.base import ActionContext, ActionResult, Outcome
from kestrel.actions.collect_evidence import CollectEvidenceAction
from kestrel.actions.isolate import IsolateAction
from kestrel.actions.label import LabelAction
from kestrel.actions.notify import NotifyAction
from kestrel.actions.terminate import TerminateAction
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.models.policy import Defaults

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


def make_incident() -> Incident:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    return Incident.from_event(FalcoEvent.model_validate(data))


def make_ctx(
    dry_run: bool = True, defaults: Defaults | None = None, uid: str | None = "uid-1"
) -> ActionContext:
    counter = itertools.count(1000)
    return ActionContext(
        incident=make_incident(),
        dry_run=dry_run,
        defaults=defaults or Defaults(),
        policy_rule="test-rule",
        pod_uid=uid,
        clock=lambda: next(counter),
    )


def test_label_emits_flag_patch() -> None:
    ctx = make_ctx()
    outcome = LabelAction().run(ctx, [])
    assert outcome.result is ActionResult.DRY_RUN
    assert outcome.finished_ns > outcome.started_ns
    payload = json.loads(outcome.detail.split(": ", 1)[1])
    assert payload["metadata"]["labels"] == {"kestrel.io/flagged": "true"}
    assert payload["metadata"]["annotations"]["kestrel.io/incident-id"] == ctx.incident.id
    assert "kestrel.io/quarantine" not in payload["metadata"]["labels"]  # label never quarantines


def test_isolate_detach_default_lists_label_swap() -> None:
    outcome = IsolateAction().run(make_ctx(), [])
    assert outcome.result is ActionResult.DRY_RUN
    assert "kestrel-quarantine" in outcome.detail
    assert "remove app labels" in outcome.detail
    assert "residual check" in outcome.detail


def test_isolate_without_detach_keeps_labels() -> None:
    defaults = Defaults.model_validate({"isolate": {"detach": False}})
    outcome = IsolateAction().run(make_ctx(defaults=defaults), [])
    assert "remove app labels" not in outcome.detail
    assert "add kestrel.io/quarantine=true" in outcome.detail


def test_collect_evidence_reports_dir_and_limits() -> None:
    ctx = make_ctx()
    outcome = CollectEvidenceAction().run(ctx, [])
    expected_dir = f"/evidence/{ctx.incident.namespace}/{ctx.incident.pod}/{ctx.incident.id}/"
    assert outcome.data["evidence_dir"] == expected_dir
    assert "timeout 30.0s" in outcome.detail


def test_terminate_skipped_without_evidence() -> None:
    outcome = TerminateAction().run(make_ctx(), [])
    assert outcome.result is ActionResult.SKIPPED
    assert outcome.detail == "evidence_unavailable"


def test_terminate_skipped_when_evidence_failed() -> None:
    failed = Outcome("collect_evidence", ActionResult.FAILED, "io error", 1, 2)
    outcome = TerminateAction().run(make_ctx(), [failed])
    assert outcome.result is ActionResult.SKIPPED


def test_terminate_proceeds_after_evidence_dry_run() -> None:
    ev = Outcome("collect_evidence", ActionResult.DRY_RUN, "...", 1, 2)
    outcome = TerminateAction().run(make_ctx(uid="uid-xyz"), [ev])
    assert outcome.result is ActionResult.DRY_RUN
    assert "uid precondition uid-xyz" in outcome.detail


def test_terminate_uses_placeholder_when_uid_missing() -> None:
    ev = Outcome("collect_evidence", ActionResult.SUCCESS, "...", 1, 2)
    outcome = TerminateAction().run(make_ctx(uid=None), [ev])
    assert "uid precondition <unknown>" in outcome.detail


def test_notify_summarizes_prior_outcomes() -> None:
    prior = [
        Outcome("label", ActionResult.DRY_RUN, "...", 1, 2),
        Outcome("isolate", ActionResult.DRY_RUN, "...", 3, 4),
    ]
    outcome = NotifyAction().run(make_ctx(), prior)
    assert "label=dry_run" in outcome.detail
    assert "isolate=dry_run" in outcome.detail
    assert "dry_run=true" in outcome.detail
