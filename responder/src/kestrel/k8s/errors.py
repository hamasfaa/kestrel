"""Domain errors for the Kubernetes boundary.

The raw ``ApiException`` never leaves the ``k8s`` package. Callers see either a domain value (a pod
snapshot, or ``None`` for not-found) or ``KubernetesError`` for anything else, so the pipeline does
not depend on the client's exception types.
"""

from __future__ import annotations


class KubernetesError(Exception):
    """A Kubernetes API call failed for a reason other than the expected not-found."""

    def __init__(self, message: str, status: int | None = None) -> None:
        super().__init__(message)
        self.status = status


class LogUnavailableError(Exception):
    """A pod log could not be read for an expected reason (e.g. no previous container, a 400).

    This is not a collection failure: `collect_evidence` records it as `not_available`.
    """
