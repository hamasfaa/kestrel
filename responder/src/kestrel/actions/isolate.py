"""`isolate`: contain the pod's network traffic (FR-ACT-03, ADR-0005).

Three steps: ensure the `kestrel-quarantine` NetworkPolicy exists, detach the pod (swap its app
labels for the quarantine label under a UID test so a replaced pod is not touched), then run the
residual check -- because NetworkPolicy is additive, another policy that still selects the pod and
has allow rules leaves it only partially isolated. A partial result is reported, not hidden.
"""

from __future__ import annotations

import json
from collections.abc import Sequence
from typing import Any, ClassVar

from kestrel.actions.base import ActionContext, ActionResult, Outcome
from kestrel.k8s.errors import KubernetesError
from kestrel.k8s.gateways import QUARANTINE_LABEL, QUARANTINE_POLICY_NAME, PodSnapshot
from kestrel.selectors import selector_matches

_KESTREL_PREFIX = "kestrel.io/"
_ORIGINAL_LABELS_ANNOTATION = "kestrel.io/original-labels"


def _escape(key: str) -> str:
    """JSON Pointer escaping (RFC 6901): ~ -> ~0, / -> ~1."""
    return key.replace("~", "~0").replace("/", "~1")


def build_isolate_ops(pod: PodSnapshot, detach: bool) -> list[dict[str, Any]]:
    """JSON Patch ops: test the UID, add the quarantine label, and (if detaching) move app labels.

    The leading ``test`` on ``/metadata/uid`` makes the whole patch fail if the pod was replaced
    since we read it. When detaching, the pod's non-kestrel labels are saved in an annotation and
    removed so the pod leaves Services and label-based allow policies.
    """
    app_labels = {k: v for k, v in pod.labels.items() if not k.startswith(_KESTREL_PREFIX)}
    ops: list[dict[str, Any]] = [{"op": "test", "path": "/metadata/uid", "value": pod.uid}]

    if pod.labels:
        ops.append(
            {"op": "add", "path": f"/metadata/labels/{_escape(QUARANTINE_LABEL)}", "value": "true"}
        )
        if detach:
            ops += [{"op": "remove", "path": f"/metadata/labels/{_escape(k)}"} for k in app_labels]
    else:
        ops.append({"op": "add", "path": "/metadata/labels", "value": {QUARANTINE_LABEL: "true"}})

    if detach:
        saved = json.dumps(app_labels, sort_keys=True)
        if pod.annotations:
            ops.append(
                {
                    "op": "add",
                    "path": f"/metadata/annotations/{_escape(_ORIGINAL_LABELS_ANNOTATION)}",
                    "value": saved,
                }
            )
        else:
            ops.append(
                {
                    "op": "add",
                    "path": "/metadata/annotations",
                    "value": {_ORIGINAL_LABELS_ANNOTATION: saved},
                }
            )
    return ops


def labels_after_isolate(pod: PodSnapshot, detach: bool) -> dict[str, str]:
    """The pod's labels once the patch is applied, for evaluating residual policies."""
    if detach:
        kept = {k: v for k, v in pod.labels.items() if k.startswith(_KESTREL_PREFIX)}
    else:
        kept = dict(pod.labels)
    kept[QUARANTINE_LABEL] = "true"
    return kept


class IsolateAction:
    name: ClassVar[str] = "isolate"

    def run(self, ctx: ActionContext, prior: Sequence[Outcome]) -> Outcome:
        started = ctx.clock()
        inc = ctx.incident
        detach = ctx.defaults.isolate.detach

        if ctx.dry_run:
            steps = [f"ensure NetworkPolicy {QUARANTINE_POLICY_NAME} in {inc.namespace}"]
            if detach:
                steps.append("store current app labels in annotation kestrel.io/original-labels")
                steps.append(
                    "patch pod (uid test): add kestrel.io/quarantine=true, remove app labels"
                )
            else:
                steps.append("patch pod (uid test): add kestrel.io/quarantine=true")
            steps.append("residual check: list NetworkPolicies and evaluate podSelectors")
            detail = f"would isolate {inc.namespace}/{inc.pod}: " + "; ".join(steps)
            return Outcome(self.name, ActionResult.DRY_RUN, detail, started, ctx.clock())

        pod, pods, netpols, events = ctx.pod, ctx.pod_gateway, ctx.netpol_gateway, ctx.events
        if pod is None or pods is None or netpols is None or events is None:  # pragma: no cover
            raise RuntimeError("live isolate requires pod, gateways and events on the context")

        try:
            netpols.ensure_quarantine_policy(inc.namespace)
            pods.json_patch_pod(inc.namespace, inc.pod, build_isolate_ops(pod, detach))
        except KubernetesError as exc:
            return Outcome(
                self.name, ActionResult.FAILED, f"isolate failed: {exc}", started, ctx.clock()
            )

        new_labels = labels_after_isolate(pod, detach)
        residual = sorted(
            info.name
            for info in netpols.list_policies(inc.namespace)
            if info.name != QUARANTINE_POLICY_NAME
            and info.has_allow_rules
            and selector_matches(info.selector, new_labels)
        )

        if residual:
            detail = f"residual allow policies: {', '.join(residual)}"
            events.record(pod, "KestrelIsolationPartial", detail, warning=True)
            return Outcome(
                self.name,
                ActionResult.PARTIAL,
                detail,
                started,
                ctx.clock(),
                data={"residual": ",".join(residual)},
            )

        events.record(pod, "KestrelIsolated", f"isolated {inc.namespace}/{inc.pod}", warning=True)
        return Outcome(
            self.name,
            ActionResult.SUCCESS,
            f"isolated {inc.namespace}/{inc.pod}",
            started,
            ctx.clock(),
        )
