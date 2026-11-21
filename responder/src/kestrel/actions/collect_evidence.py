"""`collect_evidence`: snapshot the incident to the PVC (FR-ACT-04).

Dry-run reports the destination directory and the limits it would enforce; it writes nothing. The
directory it names is also what `terminate` depends on having succeeded.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from kestrel.actions.base import ActionContext, ActionResult, Outcome


class CollectEvidenceAction:
    name: ClassVar[str] = "collect_evidence"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        if not ctx.dry_run:  # pragma: no cover - live path arrives in S3-03
            raise NotImplementedError("live collect_evidence action lands in S3-03")
        inc = ctx.incident
        evidence_dir = f"/evidence/{inc.namespace}/{inc.pod}/{inc.id}/"
        ev = ctx.defaults.evidence
        detail = (
            f"would collect evidence to {evidence_dir} "
            f"(per-log limit {int(ev.max_log_bytes)}B, total {int(ev.max_total_bytes)}B, "
            f"timeout {ev.timeout}s)"
        )
        return Outcome(
            self.name,
            ActionResult.DRY_RUN,
            detail,
            started,
            ctx.clock(),
            data={"evidence_dir": evidence_dir},
        )
