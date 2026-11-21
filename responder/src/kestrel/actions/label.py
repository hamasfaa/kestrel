"""`label`: flag the pod (FR-ACT-02). Dry-run computes the strategic-merge patch it would send."""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import ClassVar

from kestrel.actions.base import ActionContext, ActionResult, Outcome, event_time_rfc3339


class LabelAction:
    name: ClassVar[str] = "label"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        if not ctx.dry_run:  # pragma: no cover - live path arrives in S3-01
            raise NotImplementedError("live label action lands in S3-01")
        inc = ctx.incident
        patch = {
            "metadata": {
                "labels": {"kestrel.io/flagged": "true"},
                "annotations": {
                    "kestrel.io/incident-id": inc.id,
                    "kestrel.io/rule": inc.event.rule,
                    "kestrel.io/detected-at": event_time_rfc3339(inc),
                },
            }
        }
        detail = f"would patch pod {inc.namespace}/{inc.pod}: {json.dumps(patch, sort_keys=True)}"
        return Outcome(self.name, ActionResult.DRY_RUN, detail, started, ctx.clock())
