"""`label`: flag the pod (FR-ACT-02, R-07).

Adds the ``kestrel.io/flagged`` label and incident annotations. It never sets the quarantine label
(that belongs to ``isolate`` alone, R-07/D-09). Idempotent: re-running merges the same values. If
the pod already carries other incident ids, the ``incident-id`` annotation keeps a comma-separated
history, newest last, capped at 10 entries.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import ClassVar

from kestrel.actions.base import ActionContext, ActionResult, Outcome, event_time_rfc3339
from kestrel.k8s.errors import KubernetesError

_FLAGGED_LABEL = "kestrel.io/flagged"
_INCIDENT_ANNOTATION = "kestrel.io/incident-id"
_RULE_ANNOTATION = "kestrel.io/rule"
_DETECTED_AT_ANNOTATION = "kestrel.io/detected-at"
_HISTORY_CAP = 10


def merge_incident_ids(existing: str | None, incident_id: str, cap: int = _HISTORY_CAP) -> str:
    """Append ``incident_id`` to the comma-separated history unless present; cap the tail."""
    ids = [part for part in (existing or "").split(",") if part.strip()]
    if incident_id in ids:
        return ",".join(ids)
    ids.append(incident_id)
    return ",".join(ids[-cap:])


class LabelAction:
    name: ClassVar[str] = "label"

    def _patch(self, ctx: ActionContext, incident_ids: str) -> dict[str, object]:
        inc = ctx.incident
        return {
            "metadata": {
                "labels": {_FLAGGED_LABEL: "true"},
                "annotations": {
                    _INCIDENT_ANNOTATION: incident_ids,
                    _RULE_ANNOTATION: inc.event.rule,
                    _DETECTED_AT_ANNOTATION: event_time_rfc3339(inc),
                },
            }
        }

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        inc = ctx.incident
        existing = ctx.pod.annotations.get(_INCIDENT_ANNOTATION) if ctx.pod is not None else None
        incident_ids = merge_incident_ids(existing, inc.id)
        patch = self._patch(ctx, incident_ids)

        if ctx.dry_run:
            detail = (
                f"would patch pod {inc.namespace}/{inc.pod}: {json.dumps(patch, sort_keys=True)}"
            )
            return Outcome(self.name, ActionResult.DRY_RUN, detail, started, ctx.clock())

        gateway, events, pod = ctx.pod_gateway, ctx.events, ctx.pod
        if (
            gateway is None or events is None or pod is None
        ):  # pragma: no cover - processor sets these
            raise RuntimeError("live label requires pod, pod_gateway and events on the context")
        try:
            gateway.patch_pod(inc.namespace, inc.pod, patch)
        except KubernetesError as exc:
            return Outcome(
                self.name, ActionResult.FAILED, f"patch failed: {exc}", started, ctx.clock()
            )

        events.record(
            pod,
            "KestrelFlagged",
            f"Kestrel flagged this pod: rule {inc.event.rule!r} (incident {inc.id})",
        )
        return Outcome(
            self.name,
            ActionResult.SUCCESS,
            f"flagged {inc.namespace}/{inc.pod}",
            started,
            ctx.clock(),
            data={"incident_ids": incident_ids},
        )
