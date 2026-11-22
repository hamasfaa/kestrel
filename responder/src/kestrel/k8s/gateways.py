"""Pod lookup and the live-pod container check (FR-SAF-06).

The worker, holding the per-pod lock, reads the pod and confirms the Falco event refers to a
container that currently exists in it before any action runs. This closes the gap between Falco
firing and the action: a pod can be deleted and its name reused, so matching on name alone is not
enough. The gateway returns a `PodSnapshot` (a plain value) or `None` for not-found; the raw
`CoreV1Api` and its exceptions stay inside this package.
"""

from __future__ import annotations

import logging
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Protocol

from kubernetes.client import (
    CoreV1Api,
    CoreV1Event,
    NetworkingV1Api,
    V1DeleteOptions,
    V1EventSource,
    V1LabelSelector,
    V1NetworkPolicy,
    V1NetworkPolicySpec,
    V1ObjectMeta,
    V1ObjectReference,
    V1Preconditions,
)
from kubernetes.client.exceptions import ApiException

from kestrel.k8s.errors import KubernetesError, LogUnavailableError
from kestrel.selectors import LabelSelector, SelectorRequirement

logger = logging.getLogger(__name__)

QUARANTINE_POLICY_NAME = "kestrel-quarantine"
QUARANTINE_LABEL = "kestrel.io/quarantine"
_BAD_REQUEST = 400

_NOT_FOUND = 404
_ALREADY_EXISTS = 409
_REPORTER = "kestrel-responder"


@dataclass(frozen=True)
class PodSnapshot:
    """What later steps need from a pod, extracted so the client objects stay in this package."""

    namespace: str
    name: str
    uid: str
    node_name: str | None
    labels: dict[str, str]
    annotations: dict[str, str]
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


@dataclass(frozen=True)
class NetworkPolicyInfo:
    """What the residual check needs from a NetworkPolicy, with client objects left behind."""

    name: str
    selector: LabelSelector
    # True when the policy has any ingress or egress rule, i.e. it can still allow traffic.
    has_allow_rules: bool


class PodGateway(Protocol):
    def get_pod(self, namespace: str, name: str) -> PodSnapshot | None: ...

    def patch_pod(self, namespace: str, name: str, patch: dict[str, Any]) -> None: ...

    def json_patch_pod(self, namespace: str, name: str, ops: list[dict[str, Any]]) -> None: ...

    def delete_pod(self, namespace: str, name: str, uid: str) -> None: ...


class EventRecorder(Protocol):
    def record(
        self, pod: PodSnapshot, reason: str, message: str, *, warning: bool = False
    ) -> None: ...


class NetworkPolicyGateway(Protocol):
    def ensure_quarantine_policy(self, namespace: str) -> None: ...

    def list_policies(self, namespace: str) -> list[NetworkPolicyInfo]: ...


class EvidenceSource(Protocol):
    def get_pod_manifest(self, namespace: str, name: str) -> dict[str, Any] | None: ...

    def list_pod_events(self, namespace: str, pod: str, uid: str) -> list[dict[str, Any]]: ...

    def read_log(
        self, namespace: str, pod: str, container: str, *, previous: bool, limit_bytes: int
    ) -> str: ...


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

    def patch_pod(self, namespace: str, name: str, patch: dict[str, Any]) -> None:
        """Strategic-merge patch (labels/annotations only in practice). Raises on failure."""
        try:
            self._api.patch_namespaced_pod(
                name=name, namespace=namespace, body=patch, _request_timeout=self._timeout
            )
        except ApiException as exc:
            raise KubernetesError(
                f"patch pod {namespace}/{name} failed", status=exc.status
            ) from exc

    def json_patch_pod(self, namespace: str, name: str, ops: list[dict[str, Any]]) -> None:
        """JSON Patch (RFC 6902). A list body makes the client send json-patch; raises on error."""
        try:
            self._api.patch_namespaced_pod(
                name=name, namespace=namespace, body=ops, _request_timeout=self._timeout
            )
        except ApiException as exc:
            raise KubernetesError(
                f"json-patch pod {namespace}/{name} failed", status=exc.status
            ) from exc

    def delete_pod(self, namespace: str, name: str, uid: str) -> None:
        """DELETE the pod pinned to ``uid``, using the pod's default grace period.

        The UID precondition makes the API reject a recreated pod of the same name with ``409``.
        Every failure (including ``404`` when the pod is already gone) raises ``KubernetesError``
        carrying the status, which `terminate` maps: ``404`` -> ``pod_not_found``, ``409`` ->
        ``pod_replaced`` (both ``SKIPPED``), anything else a failure.
        """
        body = V1DeleteOptions(preconditions=V1Preconditions(uid=uid))
        try:
            self._api.delete_namespaced_pod(
                name=name, namespace=namespace, body=body, _request_timeout=self._timeout
            )
        except ApiException as exc:
            raise KubernetesError(
                f"delete pod {namespace}/{name} failed", status=exc.status
            ) from exc


class CoreV1NetworkPolicyGateway:
    """`NetworkPolicyGateway` backed by NetworkingV1Api. Only get, create and list (ADR-0005)."""

    def __init__(self, api: NetworkingV1Api, request_timeout: float = 10.0) -> None:
        self._api = api
        self._timeout = request_timeout

    def ensure_quarantine_policy(self, namespace: str) -> None:
        """Idempotent: present -> done; absent -> create; a create race (409) counts as present."""
        try:
            self._api.read_namespaced_network_policy(
                name=QUARANTINE_POLICY_NAME, namespace=namespace, _request_timeout=self._timeout
            )
            return
        except ApiException as exc:
            if exc.status != _NOT_FOUND:
                raise KubernetesError(
                    f"read NetworkPolicy {QUARANTINE_POLICY_NAME} failed", status=exc.status
                ) from exc
        try:
            self._api.create_namespaced_network_policy(
                namespace=namespace, body=_quarantine_policy(), _request_timeout=self._timeout
            )
        except ApiException as exc:
            if exc.status == _ALREADY_EXISTS:
                return
            raise KubernetesError(
                f"create NetworkPolicy {QUARANTINE_POLICY_NAME} failed", status=exc.status
            ) from exc

    def list_policies(self, namespace: str) -> list[NetworkPolicyInfo]:
        try:
            resp = self._api.list_namespaced_network_policy(
                namespace=namespace, _request_timeout=self._timeout
            )
        except ApiException as exc:
            raise KubernetesError(
                f"list NetworkPolicies in {namespace} failed", status=exc.status
            ) from exc
        return [networkpolicy_info(np) for np in resp.items]


def _quarantine_policy() -> V1NetworkPolicy:
    return V1NetworkPolicy(
        metadata=V1ObjectMeta(
            name=QUARANTINE_POLICY_NAME, labels={"app.kubernetes.io/managed-by": _REPORTER}
        ),
        spec=V1NetworkPolicySpec(
            pod_selector=V1LabelSelector(match_labels={QUARANTINE_LABEL: "true"}),
            policy_types=["Ingress", "Egress"],  # no ingress/egress rules => deny all
        ),
    )


def networkpolicy_info(np: Any) -> NetworkPolicyInfo:
    sel = np.spec.pod_selector
    match_labels = dict(sel.match_labels or {}) if sel is not None else {}
    exprs = (
        tuple(
            SelectorRequirement(e.key, e.operator, tuple(e.values or ()))
            for e in (sel.match_expressions or [])
        )
        if sel is not None
        else ()
    )
    return NetworkPolicyInfo(
        name=np.metadata.name,
        selector=LabelSelector(match_labels=match_labels, match_expressions=exprs),
        has_allow_rules=bool(np.spec.ingress) or bool(np.spec.egress),
    )


class CoreV1EvidenceSource:
    """Reads the pod manifest, related events and container logs for `collect_evidence`.

    Returns plain dicts/strings (via the client's own serializer) so the evidence writer never sees
    client objects. A 400 from a log read -- typically asking for a previous container that never
    existed -- is a `LogUnavailableError`, not a collection failure.
    """

    def __init__(self, api: CoreV1Api, request_timeout: float = 30.0) -> None:
        self._api = api
        self._timeout = request_timeout

    def get_pod_manifest(self, namespace: str, name: str) -> dict[str, Any] | None:
        try:
            pod = self._api.read_namespaced_pod(
                name=name, namespace=namespace, _request_timeout=self._timeout
            )
        except ApiException as exc:
            if exc.status == _NOT_FOUND:
                return None
            raise KubernetesError(f"read pod {namespace}/{name} failed", status=exc.status) from exc
        result: dict[str, Any] = self._api.api_client.sanitize_for_serialization(pod)
        return result

    def list_pod_events(self, namespace: str, pod: str, uid: str) -> list[dict[str, Any]]:
        field_selector = f"involvedObject.name={pod},involvedObject.uid={uid}"
        try:
            events = self._api.list_namespaced_event(
                namespace=namespace,
                field_selector=field_selector,
                _request_timeout=self._timeout,
            )
        except ApiException as exc:
            raise KubernetesError(
                f"list events for {namespace}/{pod} failed", status=exc.status
            ) from exc
        sanitized: list[dict[str, Any]] = [
            self._api.api_client.sanitize_for_serialization(item) for item in events.items
        ]
        return sanitized

    def read_log(
        self, namespace: str, pod: str, container: str, *, previous: bool, limit_bytes: int
    ) -> str:
        try:
            log: str = self._api.read_namespaced_pod_log(
                name=pod,
                namespace=namespace,
                container=container,
                previous=previous,
                limit_bytes=limit_bytes,
                timestamps=True,
                _request_timeout=self._timeout,
            )
        except ApiException as exc:
            if exc.status == _BAD_REQUEST:
                raise LogUnavailableError(
                    f"log for {namespace}/{pod}/{container} (previous={previous}) unavailable"
                ) from exc
            raise KubernetesError(
                f"read log {namespace}/{pod}/{container} failed", status=exc.status
            ) from exc
        return log


class CoreV1EventRecorder:
    """Writes a core/v1 Event on the affected pod (FR-AUD-02).

    Event creation must never fail the action it reports on, so an API error here is logged and
    swallowed, not raised.
    """

    def __init__(self, api: CoreV1Api, request_timeout: float = 10.0) -> None:
        self._api = api
        self._timeout = request_timeout

    def record(self, pod: PodSnapshot, reason: str, message: str, *, warning: bool = False) -> None:
        now = datetime.now(UTC)
        event = CoreV1Event(
            metadata=V1ObjectMeta(generate_name=f"{pod.name}.kestrel.", namespace=pod.namespace),
            involved_object=V1ObjectReference(
                api_version="v1", kind="Pod", name=pod.name, namespace=pod.namespace, uid=pod.uid
            ),
            reason=reason,
            message=message,
            type="Warning" if warning else "Normal",
            # `action` is required by the apiserver whenever `event_time` is set (the new-style
            # Event path): without it create_namespaced_event is rejected 422 and no Event is
            # written. The reason doubles as the action verb (e.g. KestrelEvidenceCollected).
            action=reason,
            reporting_component=_REPORTER,
            reporting_instance=_REPORTER,
            source=V1EventSource(component=_REPORTER),
            event_time=now,
            first_timestamp=now,
            last_timestamp=now,
            count=1,
        )
        try:
            self._api.create_namespaced_event(
                namespace=pod.namespace, body=event, _request_timeout=self._timeout
            )
        except ApiException as exc:
            logger.warning(
                "failed to record Event %s on %s/%s: %s",
                reason,
                pod.namespace,
                pod.name,
                exc.status,
            )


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
        annotations=dict(meta.annotations or {}),
        container_ids=frozenset(ids),
    )
