"""Pod lookup and the live-pod container check (FR-SAF-06).

The worker, holding the per-pod lock, reads the pod and confirms the Falco event refers to a
container that currently exists in it before any action runs. This closes the gap between Falco
firing and the action: a pod can be deleted and its name reused, so matching on name alone is not
enough. The gateway returns a `PodSnapshot` (a plain value) or `None` for not-found; the raw
`CoreV1Api` and its exceptions stay inside this package.
"""

from __future__ import annotations

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any, Protocol

from kubernetes.client import CoreV1Api
from kubernetes.client.exceptions import ApiException

from kestrel.k8s.errors import KubernetesError

_NOT_FOUND = 404


@dataclass(frozen=True)
class PodSnapshot:
    """What later steps need from a pod, extracted so the client objects stay in this package."""

    namespace: str
    name: str
    uid: str
    node_name: str | None
    labels: dict[str, str]
    # Full container IDs (the 64-hex part), from regular, init, and ephemeral container statuses.
    container_ids: frozenset[str]


def parse_container_id(raw: str | None) -> str | None:
    """'containerd://<64 hex>' -> '<64 hex>'. Returns None for a missing or empty value."""
    if not raw:
        return None
    return raw.split("://", 1)[-1] or None


def container_id_matches(event_container_id: str | None, container_ids: Iterable[str]) -> bool:
    """FR-SAF-06: Falco's short ``container.id`` must prefix one of the pod's full container IDs.

    Falco reports a 12-hex short id; the pod status carries the full 64-hex id. A missing event id
    cannot be confirmed, so it never matches.
    """
    if not event_container_id:
        return False
    needle = event_container_id.lower()
    return any(full.lower().startswith(needle) for full in container_ids)


class PodGateway(Protocol):
    def get_pod(self, namespace: str, name: str) -> PodSnapshot | None: ...


class CoreV1PodGateway:
    """`PodGateway` backed by the real client. 404 becomes `None`; other failures raise."""

    def __init__(self, api: CoreV1Api, request_timeout: float = 10.0) -> None:
        self._api = api
        self._timeout = request_timeout

    def get_pod(self, namespace: str, name: str) -> PodSnapshot | None:
        try:
            pod = self._api.read_namespaced_pod(
                name=name, namespace=namespace, _request_timeout=self._timeout
            )
        except ApiException as exc:
            if exc.status == _NOT_FOUND:
                return None
            raise KubernetesError(f"read pod {namespace}/{name} failed", status=exc.status) from exc
        return snapshot_from_pod(pod)


def snapshot_from_pod(pod: Any) -> PodSnapshot:
    meta = pod.metadata
    status = pod.status
    status_groups = (
        status.container_statuses,
        status.init_container_statuses,
        status.ephemeral_container_statuses,
    )
    ids = {
        parsed
        for group in status_groups
        for cs in (group or [])
        if (parsed := parse_container_id(cs.container_id)) is not None
    }
    return PodSnapshot(
        namespace=meta.namespace,
        name=meta.name,
        uid=meta.uid,
        node_name=pod.spec.node_name if pod.spec is not None else None,
        labels=dict(meta.labels or {}),
        container_ids=frozenset(ids),
    )
