from typing import Any

import pytest
from kubernetes.client import (
    V1Container,
    V1ContainerStatus,
    V1ObjectMeta,
    V1Pod,
    V1PodSpec,
    V1PodStatus,
)
from kubernetes.client.exceptions import ApiException

from kestrel.k8s.client import build_core_v1_api
from kestrel.k8s.errors import KubernetesError
from kestrel.k8s.gateways import (
    CoreV1PodGateway,
    PodSnapshot,
    container_id_matches,
    parse_container_id,
    snapshot_from_pod,
)

FULL_A = "a" * 64
FULL_B = "b" * 64


def cstatus(name: str, cid: str | None) -> V1ContainerStatus:
    return V1ContainerStatus(
        name=name, image="img", image_id="", ready=True, restart_count=0, container_id=cid
    )


def make_pod(
    *,
    labels: dict[str, str] | None = None,
    node: str | None = "node-1",
    container_ids: list[str | None] | None = None,
    init_ids: list[str | None] | None = None,
    ephemeral_ids: list[str | None] | None = None,
) -> V1Pod:
    def to_status(ids: list[str | None] | None) -> list[V1ContainerStatus] | None:
        if ids is None:
            return None
        return [cstatus(f"c{i}", cid) for i, cid in enumerate(ids)]

    return V1Pod(
        metadata=V1ObjectMeta(name="web-0", namespace="vuln-app", uid="uid-123", labels=labels),
        spec=V1PodSpec(node_name=node, containers=[V1Container(name="app")]),
        status=V1PodStatus(
            container_statuses=to_status(container_ids),
            init_container_statuses=to_status(init_ids),
            ephemeral_container_statuses=to_status(ephemeral_ids),
        ),
    )


class FakeApi:
    def __init__(self, pod: V1Pod | None = None, exc: Exception | None = None) -> None:
        self._pod = pod
        self._exc = exc
        self.calls: list[tuple[str, str, float]] = []

    def read_namespaced_pod(self, *, name: str, namespace: str, _request_timeout: float) -> Any:
        self.calls.append((name, namespace, _request_timeout))
        if self._exc is not None:
            raise self._exc
        return self._pod


# --- parse_container_id -----------------------------------------------------


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        (f"containerd://{FULL_A}", FULL_A),
        (f"docker://{FULL_A}", FULL_A),
        (None, None),
        ("", None),
        ("containerd://", None),
        (FULL_A, FULL_A),  # no scheme -> taken as-is
    ],
)
def test_parse_container_id(raw: str | None, expected: str | None) -> None:
    assert parse_container_id(raw) == expected


# --- container_id_matches ---------------------------------------------------


def test_short_id_prefix_matches_full_id() -> None:
    assert container_id_matches(FULL_A[:12], {FULL_A, FULL_B}) is True


def test_no_match_when_absent_from_pod() -> None:
    assert container_id_matches("c" * 12, {FULL_A, FULL_B}) is False


def test_missing_event_id_never_matches() -> None:
    assert container_id_matches(None, {FULL_A}) is False
    assert container_id_matches("", {FULL_A}) is False


def test_match_is_case_insensitive() -> None:
    assert container_id_matches("AAAAAAAAAAAA", {FULL_A}) is True


def test_no_match_against_empty_pod() -> None:
    assert container_id_matches(FULL_A[:12], frozenset()) is False


# --- snapshot_from_pod ------------------------------------------------------


def test_snapshot_collects_all_container_groups() -> None:
    pod = make_pod(
        labels={"app": "web"},
        container_ids=[f"containerd://{FULL_A}"],
        init_ids=[f"containerd://{FULL_B}"],
        ephemeral_ids=[f"containerd://{'c' * 64}"],
    )
    snap = snapshot_from_pod(pod)
    assert snap == PodSnapshot(
        namespace="vuln-app",
        name="web-0",
        uid="uid-123",
        node_name="node-1",
        labels={"app": "web"},
        container_ids=frozenset({FULL_A, FULL_B, "c" * 64}),
    )


def test_snapshot_tolerates_missing_statuses_labels_and_spec() -> None:
    pod = make_pod(labels=None, node=None, container_ids=None)
    snap = snapshot_from_pod(pod)
    assert snap.labels == {}
    assert snap.node_name is None
    assert snap.container_ids == frozenset()


def test_snapshot_skips_statuses_without_container_id() -> None:
    # A container not yet started has containerID None; it contributes nothing.
    pod = make_pod(container_ids=[f"containerd://{FULL_A}", None])
    assert snapshot_from_pod(pod).container_ids == frozenset({FULL_A})


# --- CoreV1PodGateway -------------------------------------------------------


def test_get_pod_returns_snapshot() -> None:
    api = FakeApi(pod=make_pod(container_ids=[f"containerd://{FULL_A}"]))
    gateway = CoreV1PodGateway(api, request_timeout=7.0)  # type: ignore[arg-type]
    snap = gateway.get_pod("vuln-app", "web-0")
    assert snap is not None
    assert snap.uid == "uid-123"
    assert api.calls == [("web-0", "vuln-app", 7.0)]


def test_get_pod_not_found_returns_none() -> None:
    api = FakeApi(exc=ApiException(status=404, reason="Not Found"))
    gateway = CoreV1PodGateway(api)  # type: ignore[arg-type]
    assert gateway.get_pod("vuln-app", "ghost") is None


def test_get_pod_other_error_raises_domain_error() -> None:
    api = FakeApi(exc=ApiException(status=500, reason="boom"))
    gateway = CoreV1PodGateway(api)  # type: ignore[arg-type]
    with pytest.raises(KubernetesError) as excinfo:
        gateway.get_pod("vuln-app", "web-0")
    assert excinfo.value.status == 500


def test_client_factory_is_importable() -> None:
    # Construction needs in-cluster credentials, so only confirm the factory wiring exists here.
    assert callable(build_core_v1_api)
