"""`collect_evidence`: snapshot the incident to the PVC (FR-ACT-04).

Writes the raw Falco event, the pod manifest, related events and container logs (current and
previous) under the incident's evidence directory, atomically and within size/time budgets, then
records the manifest digest. `terminate` depends on this having succeeded.
"""

from __future__ import annotations

import logging
from collections.abc import Sequence
from typing import Any, ClassVar

from kestrel.actions.base import ActionContext, ActionResult, Outcome
from kestrel.evidence.collector import EvidenceCollector
from kestrel.k8s.errors import KubernetesError, LogUnavailableError
from kestrel.k8s.gateways import EventRecorder, PodSnapshot

logger = logging.getLogger(__name__)

_EVIDENCE_DIGEST_ANNOTATION = "kestrel.io/evidence-sha256"


def _container_names(manifest: dict[str, Any]) -> list[str]:
    spec = manifest.get("spec") or {}
    names: list[str] = []
    for group in ("containers", "initContainers", "ephemeralContainers"):
        names += [c["name"] for c in (spec.get(group) or [])]
    return names


class CollectEvidenceAction:
    name: ClassVar[str] = "collect_evidence"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        inc = ctx.incident
        ev = ctx.defaults.evidence

        if ctx.dry_run:
            evidence_dir = f"/evidence/{inc.namespace}/{inc.pod}/{inc.id}/"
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

        source, root, pod, events = (
            ctx.evidence_source,
            ctx.evidence_dir,
            ctx.pod,
            ctx.events,
        )
        if (  # pragma: no cover - the processor sets these for live actions
            source is None or root is None or pod is None or events is None
        ):
            raise RuntimeError(
                "live collect_evidence requires evidence source, dir, pod and events"
            )

        collector = EvidenceCollector(
            root,
            namespace=inc.namespace,
            pod=inc.pod,
            incident_id=inc.id,
            max_log_bytes=int(ev.max_log_bytes),
            max_total_bytes=int(ev.max_total_bytes),
            deadline_seconds=ev.timeout,
            clock=ctx.evidence_clock,
        )
        if collector.already_collected:
            digest = collector.existing_digest()
            return self._success(
                ctx, pod, events, started, digest, collector.final_dir, "already collected"
            )

        try:
            digest = self._collect(ctx, collector, source)
        except OSError as exc:
            return Outcome(
                self.name,
                ActionResult.FAILED,
                f"evidence write failed: {exc}",
                started,
                ctx.clock(),
            )

        return self._success(ctx, pod, events, started, digest, collector.final_dir, "collected")

    def _collect(self, ctx: ActionContext, collector: EvidenceCollector, source: Any) -> str:
        inc = ctx.incident
        collector.start()
        collector.add_json("falco-event.json", inc.event.model_dump(mode="json"))

        manifest = source.get_pod_manifest(inc.namespace, inc.pod)
        node = None
        if manifest is None:
            collector.record_error("pod.json", "pod_not_found")
        else:
            collector.add_json("pod.json", manifest)
            node = (manifest.get("spec") or {}).get("nodeName")

        uid = ctx.pod_uid or inc.event.container_id or ""
        try:
            collector.add_json("events.json", source.list_pod_events(inc.namespace, inc.pod, uid))
        except KubernetesError as exc:
            collector.record_error("events.json", str(exc))

        if manifest is not None:
            self._collect_logs(ctx, collector, source, _container_names(manifest))

        return collector.finalize(pod_uid=ctx.pod_uid, node=node)

    def _collect_logs(
        self, ctx: ActionContext, collector: EvidenceCollector, source: Any, containers: list[str]
    ) -> None:
        inc = ctx.incident
        for container in containers:
            if collector.deadline_exceeded:
                collector.record_error(f"logs/{container}", "deadline_exceeded")
                break
            for previous, suffix in ((False, ".log"), (True, ".previous.log")):
                relpath = f"logs/{container}{suffix}"
                try:
                    text = source.read_log(
                        inc.namespace,
                        inc.pod,
                        container,
                        previous=previous,
                        limit_bytes=collector.max_log_bytes,
                    )
                    collector.add_log(relpath, text)
                except LogUnavailableError:
                    collector.record_error(relpath, "not_available")
                except KubernetesError as exc:
                    collector.record_error(relpath, str(exc))

    def _success(
        self,
        ctx: ActionContext,
        pod: PodSnapshot,
        events: EventRecorder,
        started: int,
        digest: str,
        final_dir: Any,
        note: str,
    ) -> Outcome:
        inc = ctx.incident
        if ctx.pod_gateway is not None:
            try:
                ctx.pod_gateway.patch_pod(
                    inc.namespace,
                    inc.pod,
                    {"metadata": {"annotations": {_EVIDENCE_DIGEST_ANNOTATION: digest}}},
                )
            except KubernetesError:
                logger.warning(
                    "could not annotate pod %s/%s with evidence digest", inc.namespace, inc.pod
                )
        events.record(
            pod,
            "KestrelEvidenceCollected",
            f"evidence collected ({note}); manifest sha256 {digest}",
        )
        return Outcome(
            self.name,
            ActionResult.SUCCESS,
            f"evidence {note}: sha256 {digest}",
            started,
            ctx.clock(),
            data={"manifest_sha256": digest, "evidence_dir": str(final_dir)},
        )
