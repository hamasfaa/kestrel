"""`notify`: send a response summary to Discord (FR-ACT-01, design 6.5).

Summarizes the actions that already ran, so policies place it last. The attacker-controlled Falco
output goes inside a fenced code block with backticks neutralized and the text capped, and the
payload disables mentions (handled by the notifier). Dry-run builds the exact message it would POST
but sends nothing; live posts it via the injected notifier. The webhook URL is never logged.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from kestrel.actions.base import ActionContext, ActionResult, Outcome
from kestrel.models.incident import Incident
from kestrel.notifier import NotifyError

_MAX_OUTPUT_CHARS = 500


def _neutralize(text: str) -> str:
    """Make attacker text safe inside a Discord ``` code block: no backtick can close the fence."""
    capped = text[:_MAX_OUTPUT_CHARS]
    if len(text) > _MAX_OUTPUT_CHARS:
        capped += "…"
    # U+02CB (modifier letter grave accent) reads like a backtick but cannot break the fence.
    return capped.replace("`", "ˋ")  # noqa: RUF001 - deliberate confusable, see above


def build_message(inc: Incident, prior: Sequence[Outcome], *, dry_run: bool) -> str:
    """The Discord message: a one-line summary plus the Falco output in a fenced code block."""
    summary = [
        f"incident {inc.id}",
        f"rule {inc.event.rule} ({inc.event.priority.name})",
        f"target {inc.namespace}/{inc.pod}",
        f"dry_run={str(dry_run).lower()}",
    ]
    summary.extend(f"{o.action}={o.result.value}" for o in prior)
    return f"**Kestrel** {' | '.join(summary)}\n```\n{_neutralize(inc.event.output)}\n```"


class NotifyAction:
    name: ClassVar[str] = "notify"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        inc = ctx.incident
        message = build_message(inc, prior, dry_run=ctx.dry_run)

        if ctx.dry_run:
            return Outcome(
                self.name,
                ActionResult.DRY_RUN,
                f"would POST Discord summary: {message}",
                started,
                ctx.clock(),
            )

        if ctx.notifier is None:
            return Outcome(
                self.name, ActionResult.SKIPPED, "notifier_not_configured", started, ctx.clock()
            )

        try:
            ctx.notifier.post(message)
        except NotifyError as exc:
            return Outcome(
                self.name, ActionResult.FAILED, f"notify failed: {exc}", started, ctx.clock()
            )

        return Outcome(
            self.name,
            ActionResult.SUCCESS,
            f"posted Discord summary for incident {inc.id}",
            started,
            ctx.clock(),
        )
