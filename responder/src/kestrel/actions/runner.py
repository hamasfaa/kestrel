"""Run a policy rule's action list in order and record each outcome (design section 5.1).

Each action receives the outcomes of the actions before it, so dependencies (e.g. terminate on
collect_evidence) and summaries (notify) work without the runner knowing them. Every outcome is
emitted as an audit record and counted. The runner does no Kubernetes I/O; the actions do (and
right now only in dry-run).
"""

from __future__ import annotations

from collections.abc import Sequence

from kestrel.actions.base import Action, ActionContext, ActionResult, Outcome, event_time_rfc3339
from kestrel.actions.collect_evidence import CollectEvidenceAction
from kestrel.actions.isolate import IsolateAction
from kestrel.actions.label import LabelAction
from kestrel.actions.notify import NotifyAction
from kestrel.actions.terminate import TerminateAction
from kestrel.models.policy import Action as PolicyAction
from kestrel.obs.audit import AuditEvent, AuditLatency, AuditRecord, AuditTarget, emit_audit
from kestrel.obs.metrics import Metrics

ACTION_REGISTRY: dict[PolicyAction, type[Action]] = {
    PolicyAction.NOTIFY: NotifyAction,
    PolicyAction.LABEL: LabelAction,
    PolicyAction.ISOLATE: IsolateAction,
    PolicyAction.COLLECT_EVIDENCE: CollectEvidenceAction,
    PolicyAction.TERMINATE: TerminateAction,
}


class ActionRunner:
    def __init__(self, metrics: Metrics) -> None:
        self._metrics = metrics

    def run(
        self,
        ctx: ActionContext,
        actions: Sequence[PolicyAction],
        seed: Sequence[Outcome] = (),
    ) -> list[Outcome]:
        # `seed` are outcomes from an earlier run in the same incident (e.g. the main action list,
        # when the processor escalates to terminate on a partial isolate). Each action sees them as
        # prior, so dependencies like terminate -> collect_evidence still resolve.
        outcomes: list[Outcome] = list(seed)
        for action in actions:
            outcome = ACTION_REGISTRY[action]().run(ctx, outcomes)
            outcomes.append(outcome)
            self._metrics.actions.labels(action=outcome.action, result=outcome.result.value).inc()
            if outcome.action == "isolate" and outcome.result is ActionResult.PARTIAL:
                self._metrics.isolation_partial.inc()
            emit_audit(self._audit(ctx, outcome))
        return outcomes

    def _audit(self, ctx: ActionContext, outcome: Outcome) -> AuditRecord:
        inc = ctx.incident
        pipeline_s = (inc.received_ns - inc.event.time_ns) / 1e9
        detection_to_response_s = (outcome.finished_ns - inc.event.time_ns) / 1e9
        return AuditRecord(
            incident_id=inc.id,
            event=AuditEvent(
                rule=inc.event.rule,
                priority=inc.event.priority.name.capitalize(),
                time=event_time_rfc3339(inc),
                source=inc.event.source,
            ),
            target=AuditTarget(
                namespace=inc.namespace,
                pod=inc.pod,
                pod_uid=ctx.pod_uid,
                container_id=inc.container_id,
            ),
            action=outcome.action,
            result=outcome.result.value,
            dry_run=ctx.dry_run,
            policy_rule=ctx.policy_rule,
            detail=outcome.detail,
            data=dict(outcome.data),
            latency=AuditLatency(
                pipeline_s=pipeline_s, detection_to_response_s=detection_to_response_s
            ),
        )
