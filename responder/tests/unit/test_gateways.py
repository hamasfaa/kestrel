from types import SimpleNamespace
from typing import Any

import pytest
from kubernetes.client import (
    ApiClient,
    V1Container,
    V1ContainerStatus,
    V1LabelSelector,
    V1LabelSelectorRequirement,
    V1NetworkPolicy,
    V1NetworkPolicyIngressRule,
    V1NetworkPolicyList,
    V1NetworkPolicySpec,
    V1ObjectMeta,
    V1Pod,
    V1PodSpec,
    V1PodStatus,
)
from kubernetes.client.exceptions import ApiException

from kestrel.k8s.client import build_core_v1_api, build_networking_v1_api
from kestrel.k8s.errors import KubernetesError, LogUnavailableError
from kestrel.k8s.gateways import (
    QUARANTINE_LABEL,
    QUARANTINE_POLICY_NAME,
    CoreV1EventRecorder,
    CoreV1EvidenceSource,
    CoreV1NetworkPolicyGateway,
    CoreV1PodGateway,
    PodSnapshot,
    container_id_matches,
    networkpolicy_info,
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
    annotations: dict[str, str] | None = None,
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
        metadata=V1ObjectMeta(
            name="web-0",
            namespace="vuln-app",
            uid="uid-123",
            labels=labels,
            annotations=annotations,
        ),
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
        self.patches: list[tuple[str, str, Any]] = []
        self.deletes: list[tuple[str, str, Any]] = []
        self.events: list[Any] = []

    def read_namespaced_pod(self, *, name: str, namespace: str, _request_timeout: float) -> Any:
        self.calls.append((name, namespace, _request_timeout))
        if self._exc is not None:
            raise self._exc
        return self._pod

    def patch_namespaced_pod(
        self, *, name: str, namespace: str, body: Any, _request_timeout: float
    ) -> Any:
        self.patches.append((name, namespace, body))
        if self._exc is not None:
            raise self._exc
        return self._pod

    def delete_namespaced_pod(
        self, *, name: str, namespace: str, body: Any, _request_timeout: float
    ) -> Any:
        self.deletes.append((name, namespace, body))
        if self._exc is not None:
            raise self._exc
        return self._pod

    def create_namespaced_event(self, *, namespace: str, body: Any, _request_timeout: float) -> Any:
        if self._exc is not None:
            raise self._exc
        self.events.append(body)
        return body


SNAP = PodSnapshot(
    namespace="vuln-app",
    name="web-0",
    uid="uid-123",
    node_name="node-1",
    labels={},
    annotations={},
    container_ids=frozenset(),
)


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
        annotations={"kestrel.io/incident-id": "inc-0"},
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
        annotations={"kestrel.io/incident-id": "inc-0"},
        container_ids=frozenset({FULL_A, FULL_B, "c" * 64}),
    )


def test_snapshot_tolerates_missing_statuses_labels_and_spec() -> None:
    pod = make_pod(labels=None, node=None, container_ids=None)
    snap = snapshot_from_pod(pod)
    assert snap.labels == {}
    assert snap.annotations == {}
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


def test_patch_pod_sends_body() -> None:
    api = FakeApi(pod=make_pod())
    gateway = CoreV1PodGateway(api, request_timeout=4.0)  # type: ignore[arg-type]
    patch = {"metadata": {"labels": {"kestrel.io/flagged": "true"}}}
    gateway.patch_pod("vuln-app", "web-0", patch)
    assert api.patches == [("web-0", "vuln-app", patch)]


def test_patch_pod_error_raises_domain_error() -> None:
    api = FakeApi(exc=ApiException(status=409, reason="conflict"))
    gateway = CoreV1PodGateway(api)  # type: ignore[arg-type]
    with pytest.raises(KubernetesError) as excinfo:
        gateway.patch_pod("vuln-app", "web-0", {})
    assert excinfo.value.status == 409


# --- CoreV1EventRecorder ----------------------------------------------------


def test_event_recorder_creates_event_on_pod() -> None:
    api = FakeApi()
    CoreV1EventRecorder(api).record(SNAP, "KestrelFlagged", "flagged it", warning=False)  # type: ignore[arg-type]
    assert len(api.events) == 1
    event = api.events[0]
    assert event.reason == "KestrelFlagged"
    assert event.type == "Normal"
    assert event.involved_object.uid == "uid-123"
    assert event.involved_object.kind == "Pod"
    assert event.reporting_component == "kestrel-responder"
    # action is required alongside event_time, or the apiserver rejects the Event with 422.
    assert event.action == "KestrelFlagged"


def test_event_recorder_warning_type() -> None:
    api = FakeApi()
    CoreV1EventRecorder(api).record(SNAP, "KestrelTerminated", "gone", warning=True)  # type: ignore[arg-type]
    assert api.events[0].type == "Warning"


def test_event_recorder_swallows_api_errors() -> None:
    api = FakeApi(exc=ApiException(status=403, reason="forbidden"))
    # Must not raise: a failed Event never fails the action it reports on.
    CoreV1EventRecorder(api).record(SNAP, "KestrelFlagged", "flagged it")  # type: ignore[arg-type]
    assert api.events == []


def test_json_patch_pod_sends_list_body() -> None:
    api = FakeApi(pod=make_pod())
    gateway = CoreV1PodGateway(api)  # type: ignore[arg-type]
    ops = [{"op": "test", "path": "/metadata/uid", "value": "uid-123"}]
    gateway.json_patch_pod("vuln-app", "web-0", ops)
    assert api.patches == [("web-0", "vuln-app", ops)]


def test_json_patch_pod_error_raises() -> None:
    api = FakeApi(exc=ApiException(status=422, reason="test failed"))
    gateway = CoreV1PodGateway(api)  # type: ignore[arg-type]
    with pytest.raises(KubernetesError) as excinfo:
        gateway.json_patch_pod("vuln-app", "web-0", [])
    assert excinfo.value.status == 422


def test_delete_pod_sends_uid_precondition() -> None:
    api = FakeApi(pod=make_pod())
    gateway = CoreV1PodGateway(api, request_timeout=6.0)  # type: ignore[arg-type]
    gateway.delete_pod("vuln-app", "web-0", "uid-123")
    name, namespace, body = api.deletes[0]
    assert (name, namespace) == ("web-0", "vuln-app")
    assert body.preconditions.uid == "uid-123"  # the recorded UID pins the delete


def test_delete_pod_error_raises_domain_error() -> None:
    api = FakeApi(exc=ApiException(status=409, reason="conflict"))
    gateway = CoreV1PodGateway(api)  # type: ignore[arg-type]
    with pytest.raises(KubernetesError) as excinfo:
        gateway.delete_pod("vuln-app", "web-0", "uid-123")
    assert excinfo.value.status == 409


# --- CoreV1NetworkPolicyGateway ---------------------------------------------


class FakeNetApi:
    def __init__(
        self,
        *,
        read_exc: Exception | None = None,
        create_exc: Exception | None = None,
        policies: list[V1NetworkPolicy] | None = None,
    ) -> None:
        self.read_exc = read_exc
        self.create_exc = create_exc
        self.policies = policies or []
        self.created: list[V1NetworkPolicy] = []
        self.listed = False

    def read_namespaced_network_policy(
        self, *, name: str, namespace: str, _request_timeout: float
    ) -> Any:
        if self.read_exc is not None:
            raise self.read_exc
        return V1NetworkPolicy(metadata=V1ObjectMeta(name=name))

    def create_namespaced_network_policy(
        self, *, namespace: str, body: V1NetworkPolicy, _request_timeout: float
    ) -> Any:
        if self.create_exc is not None:
            raise self.create_exc
        self.created.append(body)
        return body

    def list_namespaced_network_policy(self, *, namespace: str, _request_timeout: float) -> Any:
        self.listed = True
        return V1NetworkPolicyList(items=self.policies)


def test_ensure_quarantine_noop_when_present() -> None:
    api = FakeNetApi()  # read succeeds
    CoreV1NetworkPolicyGateway(api).ensure_quarantine_policy("vuln-app")  # type: ignore[arg-type]
    assert api.created == []


def test_ensure_quarantine_creates_when_absent() -> None:
    api = FakeNetApi(read_exc=ApiException(status=404, reason="Not Found"))
    CoreV1NetworkPolicyGateway(api).ensure_quarantine_policy("vuln-app")  # type: ignore[arg-type]
    assert len(api.created) == 1
    policy = api.created[0]
    assert policy.spec is not None
    assert policy.metadata is not None
    assert policy.spec.pod_selector is not None
    assert policy.metadata.name == QUARANTINE_POLICY_NAME
    assert policy.spec.pod_selector.match_labels == {QUARANTINE_LABEL: "true"}
    assert policy.spec.policy_types == ["Ingress", "Egress"]
    # deny all: no ingress or egress rules
    assert policy.spec.ingress is None
    assert policy.spec.egress is None


def test_ensure_quarantine_tolerates_create_conflict() -> None:
    api = FakeNetApi(
        read_exc=ApiException(status=404, reason="Not Found"),
        create_exc=ApiException(status=409, reason="AlreadyExists"),
    )
    # A create race must not raise.
    CoreV1NetworkPolicyGateway(api).ensure_quarantine_policy("vuln-app")  # type: ignore[arg-type]


def test_ensure_quarantine_read_error_raises() -> None:
    api = FakeNetApi(read_exc=ApiException(status=500, reason="boom"))
    with pytest.raises(KubernetesError) as excinfo:
        CoreV1NetworkPolicyGateway(api).ensure_quarantine_policy("vuln-app")  # type: ignore[arg-type]
    assert excinfo.value.status == 500


def test_ensure_quarantine_create_error_raises() -> None:
    api = FakeNetApi(
        read_exc=ApiException(status=404, reason="Not Found"),
        create_exc=ApiException(status=403, reason="Forbidden"),
    )
    with pytest.raises(KubernetesError) as excinfo:
        CoreV1NetworkPolicyGateway(api).ensure_quarantine_policy("vuln-app")  # type: ignore[arg-type]
    assert excinfo.value.status == 403


def test_list_policies_error_raises() -> None:
    api = FakeNetApi(read_exc=None)
    api.list_namespaced_network_policy = _raise_list  # type: ignore[method-assign]
    with pytest.raises(KubernetesError):
        CoreV1NetworkPolicyGateway(api).list_policies("vuln-app")  # type: ignore[arg-type]


def _raise_list(*, namespace: str, _request_timeout: float) -> Any:
    raise ApiException(status=500, reason="boom")


def test_list_policies_maps_to_info() -> None:
    allow = V1NetworkPolicy(
        metadata=V1ObjectMeta(name="allow-ingress"),
        spec=V1NetworkPolicySpec(
            pod_selector=V1LabelSelector(match_labels={"app": "web"}),
            ingress=[V1NetworkPolicyIngressRule()],
            policy_types=["Ingress"],
        ),
    )
    deny = V1NetworkPolicy(
        metadata=V1ObjectMeta(name="deny-all"),
        spec=V1NetworkPolicySpec(pod_selector=V1LabelSelector(), policy_types=["Ingress"]),
    )
    api = FakeNetApi(policies=[allow, deny])
    infos = CoreV1NetworkPolicyGateway(api).list_policies("vuln-app")  # type: ignore[arg-type]
    by_name = {i.name: i for i in infos}
    assert by_name["allow-ingress"].has_allow_rules is True
    assert by_name["allow-ingress"].selector.match_labels == {"app": "web"}
    assert by_name["deny-all"].has_allow_rules is False
    assert by_name["deny-all"].selector.is_empty


def test_networkpolicy_info_reads_match_expressions() -> None:
    np = V1NetworkPolicy(
        metadata=V1ObjectMeta(name="expr"),
        spec=V1NetworkPolicySpec(
            pod_selector=V1LabelSelector(
                match_expressions=[
                    V1LabelSelectorRequirement(key="tier", operator="In", values=["fe", "be"])
                ]
            ),
            egress=[{}],
            policy_types=["Egress"],
        ),
    )
    info = networkpolicy_info(np)
    assert info.has_allow_rules is True
    req = info.selector.match_expressions[0]
    assert (req.key, req.operator, req.values) == ("tier", "In", ("fe", "be"))


# --- CoreV1EvidenceSource ---------------------------------------------------


class FakeEvidenceApi:
    def __init__(
        self,
        *,
        pod: V1Pod | None = None,
        pod_exc: Exception | None = None,
        events: list[Any] | None = None,
        events_exc: Exception | None = None,
        log_text: str = "line\n",
        log_exc: Exception | None = None,
    ) -> None:
        self.api_client = ApiClient()
        self._pod = pod
        self._pod_exc = pod_exc
        self._events = events or []
        self._events_exc = events_exc
        self._log_text = log_text
        self._log_exc = log_exc
        self.log_calls: list[tuple[str, bool, int]] = []
        self.event_selectors: list[str] = []

    def read_namespaced_pod(self, *, name: str, namespace: str, _request_timeout: float) -> Any:
        if self._pod_exc is not None:
            raise self._pod_exc
        return self._pod

    def list_namespaced_event(
        self, *, namespace: str, field_selector: str, _request_timeout: float
    ) -> Any:
        self.event_selectors.append(field_selector)
        if self._events_exc is not None:
            raise self._events_exc
        return SimpleNamespace(items=self._events)

    def read_namespaced_pod_log(
        self,
        *,
        name: str,
        namespace: str,
        container: str,
        previous: bool,
        limit_bytes: int,
        timestamps: bool,
        _request_timeout: float,
    ) -> Any:
        self.log_calls.append((container, previous, limit_bytes))
        if self._log_exc is not None:
            raise self._log_exc
        return self._log_text


def test_get_pod_manifest_sanitizes() -> None:
    api = FakeEvidenceApi(pod=make_pod(labels={"app": "web"}))
    manifest = CoreV1EvidenceSource(api).get_pod_manifest("vuln-app", "web-0")  # type: ignore[arg-type]
    assert manifest is not None
    assert manifest["metadata"]["name"] == "web-0"
    assert manifest["metadata"]["labels"] == {"app": "web"}


def test_get_pod_manifest_not_found_returns_none() -> None:
    api = FakeEvidenceApi(pod_exc=ApiException(status=404, reason="Not Found"))
    assert CoreV1EvidenceSource(api).get_pod_manifest("vuln-app", "ghost") is None  # type: ignore[arg-type]


def test_get_pod_manifest_other_error_raises() -> None:
    api = FakeEvidenceApi(pod_exc=ApiException(status=500, reason="boom"))
    with pytest.raises(KubernetesError):
        CoreV1EvidenceSource(api).get_pod_manifest("vuln-app", "web-0")  # type: ignore[arg-type]


def test_list_pod_events_uses_uid_field_selector() -> None:
    api = FakeEvidenceApi(events=[V1ObjectMeta(name="e1")])
    out = CoreV1EvidenceSource(api).list_pod_events("vuln-app", "web-0", "uid-9")  # type: ignore[arg-type]
    assert api.event_selectors == ["involvedObject.name=web-0,involvedObject.uid=uid-9"]
    assert isinstance(out, list)


def test_list_pod_events_error_raises() -> None:
    api = FakeEvidenceApi(events_exc=ApiException(status=403, reason="forbidden"))
    with pytest.raises(KubernetesError):
        CoreV1EvidenceSource(api).list_pod_events("vuln-app", "web-0", "uid")  # type: ignore[arg-type]


def test_read_log_passes_limit_and_previous() -> None:
    api = FakeEvidenceApi(log_text="log body")
    text = CoreV1EvidenceSource(api).read_log(  # type: ignore[arg-type]
        "vuln-app", "web-0", "app", previous=False, limit_bytes=42
    )
    assert text == "log body"
    assert api.log_calls == [("app", False, 42)]


def test_read_log_400_is_log_unavailable() -> None:
    api = FakeEvidenceApi(log_exc=ApiException(status=400, reason="previous terminated"))
    with pytest.raises(LogUnavailableError):
        CoreV1EvidenceSource(api).read_log(  # type: ignore[arg-type]
            "vuln-app", "web-0", "app", previous=True, limit_bytes=10
        )


def test_read_log_other_error_raises_kubernetes_error() -> None:
    api = FakeEvidenceApi(log_exc=ApiException(status=500, reason="boom"))
    with pytest.raises(KubernetesError):
        CoreV1EvidenceSource(api).read_log(  # type: ignore[arg-type]
            "vuln-app", "web-0", "app", previous=False, limit_bytes=10
        )


def test_client_factories_are_importable() -> None:
    # Construction needs in-cluster credentials, so only confirm the factory wiring exists here.
    assert callable(build_core_v1_api)
    assert callable(build_networking_v1_api)
