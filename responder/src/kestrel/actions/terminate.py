"""`terminate`: delete the pod after evidence is secured (FR-ACT-05).

Depends on `collect_evidence`: if that did not get far enough in this incident, terminate is
`SKIPPED` with detail `evidence_unavailable` (design section 5.2). Otherwise dry-run reports the
`DELETE` with a UID precondition it would issue.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from kestrel.actions.base import PROCEEDING_RESULTS, ActionContext, ActionResult, Outcome

_EVIDENCE = "collect_evidence"


class TerminateAction:
    name: ClassVar[str] = "terminate"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        if not ctx.dry_run:  # pragma: no cover - live path arrives in S3-04
            raise NotImplementedError("live terminate action lands in S3-04")

        evidence = next((o for o in prior if o.action == _EVIDENCE), None)
        if evidence is None or evidence.result not in PROCEEDING_RESULTS:
            return Outcome(
                self.name, ActionResult.SKIPPED, "evidence_unavailable", started, ctx.clock()
            )

        inc = ctx.incident
        uid = ctx.pod_uid or "<unknown>"
        detail = (
            f"would DELETE pod {inc.namespace}/{inc.pod} with uid precondition {uid} "
            "(pod's default grace period)"
        )
        return Outcome(self.name, ActionResult.DRY_RUN, detail, started, ctx.clock())
