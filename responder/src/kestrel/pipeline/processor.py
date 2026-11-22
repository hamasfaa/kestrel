"""The worker-side incident processor (design section 5).

Runs on a worker thread for each dequeued incident and applies the pipeline in order: dedup, the two
namespace gates, policy match, rate limit, then — under the per-pod lock — pod lookup and the live
container check, before building the `ActionContext` and running the matched rule's actions. Each
rejection is logged with a reason and counted in `kestrel_events_ignored_total{reason}`; dedup drops
are counted separately. After the action list, a partial isolate escalates to terminate when the
policy's `isolate.onPartial` is `terminate`.
"""

from __future__ import annotations

import logging
import time
from collections.abc import Callable, Sequence
from typing import Protocol

from kestrel.actions.base import ActionContext, ActionResult, Outcome
from kestrel.actions.runner import ActionRunner
from kestrel.config import Settings
from kestrel.k8s.gateways import (
    EventRecorder,
    EvidenceSource,
    NetworkPolicyGateway,
    PodGateway,
    PodSnapshot,
    container_id_matches,
)
from kestrel.models.incident import Incident
from kestrel.models.policy import MANDATORY_PROTECTED_NAMESPACES, Action, PolicyRule, ResponsePolicy
from kestrel.notifier import Notifier
from kestrel.obs.metrics import Metrics
from kestrel.pipeline.dedup import Deduplicator
from kestrel.pipeline.locks import PerPodLocks
from kestrel.pipeline.ratelimit import TokenBucket
from kestrel.pipeline.safety import namespace_verdict
from kestrel.policy.engine import match_rule

logger = logging.getLogger(__name__)


class Runner(Protocol):
    """The action runner the processor drives. `ActionRunner` satisfies it; tests use a fake."""

    def run(
        self, ctx: ActionContext, actions: Sequence[Action], seed: Sequence[Outcome] = ()
    ) -> list[Outcome]: ...


class Processor:
    def __init__(
        self,
        *,
        settings: Settings,
        policy: ResponsePolicy,
        metrics: Metrics,
        pod_gateway: PodGateway,
        netpol_gateway: NetworkPolicyGateway,
        evidence_source: EvidenceSource,
        events: EventRecorder,
        notifier: Notifier | None,
        deduplicator: Deduplicator | None = None,
        rate_limiter: TokenBucket | None = None,
        locks: PerPodLocks | None = None,
        runner: Runner | None = None,
        clock: Callable[[], int] = time.time_ns,
        evidence_clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._settings = settings
        self._policy = policy
        self._metrics = metrics
        self._pods = pod_gateway
        self._netpols = netpol_gateway
        self._evidence_source = evidence_source
        self._events = events
        self._notifier = notifier
        defaults = policy.defaults
        self._protected = MANDATORY_PROTECTED_NAMESPACES | frozenset(defaults.protected_namespaces)
        self._targets = settings.target_namespaces
        # `is None`, not `or`: Deduplicator and PerPodLocks define __len__, so an empty injected
        # instance is falsy and `or` would silently discard it for a fresh default.
        self._dedup = (
            deduplicator if deduplicator is not None else Deduplicator(defaults.dedup_window)
        )
        self._rate = (
            rate_limiter
            if rate_limiter is not None
            else TokenBucket(defaults.rate_limit.capacity, defaults.rate_limit.refill_per_minute)
        )
        self._locks = locks if locks is not None else PerPodLocks()
        self._runner = runner if runner is not None else ActionRunner(metrics)
        self._clock = clock
        self._evidence_clock = evidence_clock

    def handle(self, incident: Incident) -> None:
        """The WorkerPool handler. Never raises: worker-level failures are the pool's concern."""
        if self._dedup.is_duplicate(incident.event.rule, incident.namespace, incident.pod):
            self._metrics.events_deduplicated.labels(rule=incident.event.rule).inc()
            logger.info("deduplicated incident %s (%s)", incident.id, incident.event.rule)
            return

        verdict = namespace_verdict(incident.namespace, self._protected, self._targets)
        if verdict is not None:
            self._ignore(incident, verdict.value)
            return

        rule = match_rule(self._policy, incident.event)
        if rule is None:
            self._ignore(incident, "no_policy_match")
            return

        if not self._rate.try_acquire():
            self._ignore(incident, "rate_limited")
            return

        with self._locks.acquire(incident.namespace, incident.pod):
            pod = self._pods.get_pod(incident.namespace, incident.pod)
            if pod is None:
                self._ignore(incident, "pod_not_found")
                return
            if not container_id_matches(incident.container_id, pod.container_ids):
                self._ignore(incident, "container_mismatch")
                return

            ctx = self._context(incident, rule, pod)
            outcomes = self._runner.run(ctx, rule.actions)
            self._escalate_on_partial(ctx, rule, outcomes)

    def _context(self, incident: Incident, rule: PolicyRule, pod: PodSnapshot) -> ActionContext:
        dry_run = self._settings.force_dry_run or self._policy.defaults.dry_run or rule.dry_run
        return ActionContext(
            incident=incident,
            dry_run=dry_run,
            defaults=self._policy.defaults,
            policy_rule=rule.name,
            pod_uid=pod.uid,
            pod=pod,
            pod_gateway=self._pods,
            netpol_gateway=self._netpols,
            evidence_source=self._evidence_source,
            evidence_dir=self._settings.evidence_dir,
            events=self._events,
            notifier=self._notifier,
            clock=self._clock,
            evidence_clock=self._evidence_clock,
        )

    def _escalate_on_partial(
        self, ctx: ActionContext, rule: PolicyRule, outcomes: list[Outcome]
    ) -> None:
        if self._policy.defaults.isolate.on_partial != "terminate":
            return
        partial = any(o.action == "isolate" and o.result is ActionResult.PARTIAL for o in outcomes)
        already_terminated = any(o.action == "terminate" for o in outcomes)
        if not partial or already_terminated:
            return
        logger.info("isolate partial for incident %s: escalating to terminate", ctx.incident.id)
        self._runner.run(ctx, [Action.TERMINATE], seed=outcomes)

    def _ignore(self, incident: Incident, reason: str) -> None:
        self._metrics.events_ignored.labels(reason=reason).inc()
        logger.info(
            "ignored incident %s: %s (ns=%s pod=%s rule=%r)",
            incident.id,
            reason,
            incident.namespace,
            incident.pod,
            incident.event.rule,
        )
