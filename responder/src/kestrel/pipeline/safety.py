"""Namespace gating before any action is considered (FR-SAF-03, FR-SAF-04).

Two checks run in order, before policy evaluation:

1. Protected namespace: the mandatory floor (kube-system, falco, kestrel, monitoring)
   unioned with the policy's list. The responder never acts here, and RBAC grants it nothing here
   either, so this is defence in depth.
2. Target allowlist: the namespace must be one the responder was configured to act in; anything else
   is ignored.

Protected is checked first, so a namespace that is both protected and untargeted reports as
protected. Pure functions over explicit sets: no shared state, trivially thread-safe.
"""

from __future__ import annotations

from enum import StrEnum


class IgnoreReason(StrEnum):
    PROTECTED_NAMESPACE = "protected_namespace"
    NAMESPACE_NOT_TARGETED = "namespace_not_targeted"


def namespace_verdict(
    namespace: str,
    protected: frozenset[str],
    targets: frozenset[str],
) -> IgnoreReason | None:
    """Return the reason to ignore the event, or ``None`` if its namespace may be acted in."""
    if namespace in protected:
        return IgnoreReason.PROTECTED_NAMESPACE
    if namespace not in targets:
        return IgnoreReason.NAMESPACE_NOT_TARGETED
    return None
