import itertools
import json
from pathlib import Path

from kestrel.actions.base import ActionContext, ActionResult, Outcome
from kestrel.actions.notify import NotifyAction, build_message
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.models.policy import Defaults
from kestrel.notifier import NotifyError

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


def make_incident(output: str | None = None) -> Incident:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    if output is not None:
        data["output"] = output
    return Incident.from_event(FalcoEvent.model_validate(data))


class FakeNotifier:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.posted: list[str] = []

    def post(self, content: str) -> None:
        self.posted.append(content)
        if self.error is not None:
            raise self.error


def ctx(
    notifier: FakeNotifier | None, *, dry_run: bool = False, incident: Incident | None = None
) -> ActionContext:
    counter = itertools.count(1)
    return ActionContext(
        incident=incident or make_incident(),
        dry_run=dry_run,
        defaults=Defaults(),
        policy_rule="r",
        pod_uid="uid-1",
        notifier=notifier,
        clock=lambda: next(counter),
    )


def test_posts_summary_and_reports_success() -> None:
    notifier = FakeNotifier()
    c = ctx(notifier)
    prior = [Outcome("isolate", ActionResult.SUCCESS, "...", 1, 2)]
    outcome = NotifyAction().run(c, prior)

    assert outcome.result is ActionResult.SUCCESS
    assert len(notifier.posted) == 1
    assert "isolate=success" in notifier.posted[0]
    assert c.incident.id in outcome.detail


def test_skipped_when_notifier_not_configured() -> None:
    outcome = NotifyAction().run(ctx(None), [])
    assert outcome.result is ActionResult.SKIPPED
    assert outcome.detail == "notifier_not_configured"


def test_notify_failure_is_reported_not_raised() -> None:
    notifier = FakeNotifier(error=NotifyError("discord returned status 500"))
    outcome = NotifyAction().run(ctx(notifier), [])
    assert outcome.result is ActionResult.FAILED
    assert "notify failed" in outcome.detail


def test_dry_run_builds_message_but_sends_nothing() -> None:
    notifier = FakeNotifier()
    outcome = NotifyAction().run(ctx(notifier, dry_run=True), [])
    assert outcome.result is ActionResult.DRY_RUN
    assert notifier.posted == []
    assert "dry_run=true" in outcome.detail


def test_message_neutralizes_backticks_in_attacker_output() -> None:
    inc = make_incident(output="shell ran `id` && cat /etc/shadow")
    message = build_message(inc, [], dry_run=False)
    assert "`id`" not in message  # attacker backticks cannot close the code fence
    grave = chr(0x02CB)  # the confusable replacement; built at runtime to avoid a literal in source
    assert f"{grave}id{grave}" in message
    # exactly the six fence backticks remain
    assert message.count("`") == 6


def test_message_caps_long_output() -> None:
    inc = make_incident(output="A" * 800)
    message = build_message(inc, [], dry_run=False)
    assert "A" * 500 in message
    assert "A" * 501 not in message
    assert "…" in message
