"""`notify`: send a response summary to Discord (FR-ACT-01).

Summarizes the actions that already ran, so policies place it last. Dry-run builds the summary text
it would POST; it sends nothing and never logs the webhook URL.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from kestrel.actions.base import ActionContext, ActionResult, Outcome


class NotifyAction:
    name: ClassVar[str] = "notify"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        if not ctx.dry_run:  # pragma: no cover - live path arrives in S3-05
            raise NotImplementedError("live notify action lands in S3-05")
        inc = ctx.incident
        parts = [
            f"incident {inc.id}",
            f"rule {inc.event.rule} ({inc.event.priority.name})",
            f"target {inc.namespace}/{inc.pod}",
            f"dry_run={str(ctx.dry_run).lower()}",
        ]
        parts.extend(f"{o.action}={o.result.value}" for o in prior)
        detail = "would POST Discord summary: " + " | ".join(parts)
        return Outcome(self.name, ActionResult.DRY_RUN, detail, started, ctx.clock())
