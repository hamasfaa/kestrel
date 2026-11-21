"""`isolate`: contain the pod's network traffic (FR-ACT-03, ADR-0005).

Dry-run lists the steps it would take: ensure the quarantine NetworkPolicy, (optionally) detach the
pod from its Services by swapping app labels for the quarantine label under a UID test, then run the
residual-allow-policy check. No write happens here.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from kestrel.actions.base import ActionContext, ActionResult, Outcome


class IsolateAction:
    name: ClassVar[str] = "isolate"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        if not ctx.dry_run:  # pragma: no cover - live path arrives in S3-02
            raise NotImplementedError("live isolate action lands in S3-02")
        inc = ctx.incident
        steps = [f"ensure NetworkPolicy kestrel-quarantine in {inc.namespace}"]
        if ctx.defaults.isolate.detach:
            steps.append("store current app labels in annotation kestrel.io/original-labels")
            steps.append("patch pod (uid test): add kestrel.io/quarantine=true, remove app labels")
        else:
            steps.append("patch pod (uid test): add kestrel.io/quarantine=true")
        steps.append("residual check: list NetworkPolicies and evaluate podSelectors")
        detail = f"would isolate {inc.namespace}/{inc.pod}: " + "; ".join(steps)
        return Outcome(self.name, ActionResult.DRY_RUN, detail, started, ctx.clock())
