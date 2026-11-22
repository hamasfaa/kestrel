"""`terminate`: delete the pod after evidence is secured (FR-ACT-05).

Depends on `collect_evidence`: if that did not get far enough in this incident, terminate is
`SKIPPED` with detail `evidence_unavailable` (design section 5.2). Otherwise it issues a `DELETE`
pinned to the recorded pod UID (design section 6.4). A UID mismatch (`409`) means the pod was
replaced since lookup and is reported `SKIPPED`, `pod_replaced`; a `404` means it is already gone,
`SKIPPED`, `pod_not_found`. Dry-run reports the DELETE it would issue without touching the cluster.
"""

from __future__ import annotations

from collections.abc import Sequence
from typing import ClassVar

from kestrel.actions.base import PROCEEDING_RESULTS, ActionContext, ActionResult, Outcome
from kestrel.k8s.errors import KubernetesError

_EVIDENCE = "collect_evidence"
_NOT_FOUND = 404
_CONFLICT = 409


class TerminateAction:
    name: ClassVar[str] = "terminate"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        inc = ctx.incident

        evidence = next((o for o in prior if o.action == _EVIDENCE), None)
        if evidence is None or evidence.result not in PROCEEDING_RESULTS:
            return Outcome(
                self.name, ActionResult.SKIPPED, "evidence_unavailable", started, ctx.clock()
            )

        if ctx.dry_run:
            precondition = ctx.pod_uid or "<unknown>"
            detail = (
                f"would DELETE pod {inc.namespace}/{inc.pod} with uid precondition {precondition} "
                "(pod's default grace period)"
            )
            return Outcome(self.name, ActionResult.DRY_RUN, detail, started, ctx.clock())

        pod, pods, events, uid = ctx.pod, ctx.pod_gateway, ctx.events, ctx.pod_uid
        if (  # pragma: no cover - the processor sets these for live actions
            pod is None or pods is None or events is None or uid is None
        ):
            raise RuntimeError("live terminate requires pod, gateway, events and uid on context")

        try:
            pods.delete_pod(inc.namespace, inc.pod, uid)
        except KubernetesError as exc:
            if exc.status == _NOT_FOUND:
                return Outcome(
                    self.name, ActionResult.SKIPPED, "pod_not_found", started, ctx.clock()
                )
            if exc.status == _CONFLICT:
                return Outcome(
                    self.name, ActionResult.SKIPPED, "pod_replaced", started, ctx.clock()
                )
            return Outcome(
                self.name, ActionResult.FAILED, f"terminate failed: {exc}", started, ctx.clock()
            )

        message = f"deleted pod {inc.namespace}/{inc.pod} (uid {uid})"
        events.record(pod, "KestrelTerminated", message, warning=True)
        return Outcome(self.name, ActionResult.SUCCESS, message, started, ctx.clock())
