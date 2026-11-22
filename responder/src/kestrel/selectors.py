"""Kubernetes label-selector evaluation (ADR-0005 residual check).

`isolate` detaches a pod's app labels, then has to decide whether any *other* NetworkPolicy still
selects the pod on its new labels. That means evaluating each policy's `podSelector` against a label
set, with the same semantics the API server uses: an empty selector matches all, `matchLabels`
and `matchExpressions` (In, NotIn, Exists, DoesNotExist) all AND together. Pure data + functions, so
it is unit-tested directly against those semantics and shared by the gateway and the action.
"""

from __future__ import annotations

from collections.abc import Mapping
from dataclasses import dataclass, field

IN = "In"
NOT_IN = "NotIn"
EXISTS = "Exists"
DOES_NOT_EXIST = "DoesNotExist"


@dataclass(frozen=True)
class SelectorRequirement:
    key: str
    operator: str
    values: tuple[str, ...] = ()


@dataclass(frozen=True)
class LabelSelector:
    match_labels: Mapping[str, str] = field(default_factory=dict)
    match_expressions: tuple[SelectorRequirement, ...] = ()

    @property
    def is_empty(self) -> bool:
        return not self.match_labels and not self.match_expressions


def _requirement_matches(req: SelectorRequirement, labels: Mapping[str, str]) -> bool:
    present = req.key in labels
    if req.operator == IN:
        return present and labels[req.key] in req.values
    if req.operator == NOT_IN:
        return not present or labels[req.key] not in req.values
    if req.operator == EXISTS:
        return present
    if req.operator == DOES_NOT_EXIST:
        return not present
    raise ValueError(f"unknown selector operator: {req.operator!r}")


def selector_matches(selector: LabelSelector, labels: Mapping[str, str]) -> bool:
    """True if `labels` satisfy the selector. An empty selector matches everything."""
    for key, value in selector.match_labels.items():
        if labels.get(key) != value:
            return False
    return all(_requirement_matches(req, labels) for req in selector.match_expressions)
