"""End-to-end tests against a real cluster (testing-and-ci section 3).

The suite shares one e2e-target pod and runs in file order: the auth/protected/dry-run checks first
(while the target is pristine), then label, evidence, isolate and terminate, each acting on the
current target pod and composing with the ReplicaSet's replacements. Every test drives the responder
only by POSTing a synthetic Falco event; assertions read real cluster state.

Fixtures (core_v1, networking_v1, responder_url, post_event, ...) come from conftest.py.
"""

from __future__ import annotations

import subprocess
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from kubernetes import client
from kubernetes.client.exceptions import ApiException

from kestrel.k8s.gateways import parse_container_id

pytestmark = pytest.mark.e2e

REPO_ROOT = Path(__file__).resolve().parents[3]
EVIDENCE_READER = REPO_ROOT / "deploy" / "tools" / "evidence-reader.yaml"

TARGET_NS = "e2e-target"
TARGET_APP = "e2e-target"

FLAGGED_LABEL = "kestrel.io/flagged"
QUARANTINE_LABEL = "kestrel.io/quarantine"
INCIDENT_ANNOTATION = "kestrel.io/incident-id"
RULE_ANNOTATION = "kestrel.io/rule"
ORIGINAL_LABELS_ANNOTATION = "kestrel.io/original-labels"
EVIDENCE_DIGEST_ANNOTATION = "kestrel.io/evidence-sha256"
QUARANTINE_POLICY = "kestrel-quarantine"

ACTION_TIMEOUT_S = 30.0
POLL_INTERVAL_S = 1.0


# --- helpers -----------------------------------------------------------------
def kubectl(
    *args: str, check: bool = True, input_text: str | None = None
) -> subprocess.CompletedProcess[str]:
    """Run kubectl and capture text output. Tests run on the host (CI runner), not in-cluster."""
    return subprocess.run(
        ["kubectl", *args],
        check=check,
        capture_output=True,
        text=True,
        input=input_text,
        timeout=120,
    )


def kubectl_exec(
    namespace: str, pod: str, script: str, *, check: bool = True
) -> subprocess.CompletedProcess[str]:
    """Run a /bin/sh script inside a pod via kubectl exec."""
    return kubectl("-n", namespace, "exec", pod, "--", "sh", "-c", script, check=check)


def make_payload(rule: str, namespace: str, pod: str, container_id: str) -> dict[str, Any]:
    """A minimal Falcosidekick-shaped event the responder accepts (models/falco.py)."""
    return {
        "output": f"e2e synthetic event for {rule}",
        "priority": "Warning",
        "rule": rule,
        "source": "syscall",
        "time": "2026-12-01T00:00:00.000000000Z",
        "output_fields": {
            "k8s.ns.name": namespace,
            "k8s.pod.name": pod,
            "container.id": container_id,
        },
    }


def current_target_pod(core_v1: client.CoreV1Api) -> Any:
    """The running e2e-target pod still owned by its Deployment (app label intact), or None.

    After isolate detaches a pod its app label is removed, so it drops out of this selector and the
    ReplicaSet's replacement is returned instead.
    """
    pods = core_v1.list_namespaced_pod(
        TARGET_NS, label_selector=f"app.kubernetes.io/name={TARGET_APP}"
    )
    for pod in _items(pods):
        if pod.status.phase == "Running" and pod.metadata.deletion_timestamp is None:
            return pod
    return None


def short_container_id(pod: Any) -> str:
    """The 12-hex short id Falco would report, from the pod's first running container."""
    for cs in pod.status.container_statuses or []:
        parsed = parse_container_id(cs.container_id)
        if parsed is not None:
            return parsed[:12]
    raise AssertionError(f"pod {pod.metadata.name} has no container id yet")


def wait_until(predicate: Callable[[], bool], *, timeout: float = ACTION_TIMEOUT_S) -> bool:
    """Poll predicate until true or timeout. Returns the final value."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(POLL_INTERVAL_S)
    return predicate()


def _require_target(core_v1: client.CoreV1Api) -> Any:
    pod = current_target_pod(core_v1)
    assert pod is not None, "no running e2e-target pod"
    return pod


def _items(list_response: Any) -> list[Any]:
    """The ``.items`` of a list response as plain objects (the client stubs mark fields Optional,
    which is noise for e2e assertions)."""
    return list(list_response.items)


def _read_pod(core_v1: client.CoreV1Api, name: str, namespace: str = TARGET_NS) -> Any:
    """read_namespaced_pod as a plain object; the client's stubs mark every field Optional, which is
    noise for e2e assertions, so the result is treated as Any."""
    return core_v1.read_namespaced_pod(name, namespace)


def _pod_labels(core_v1: client.CoreV1Api, name: str) -> dict[str, str]:
    try:
        pod = _read_pod(core_v1, name)
    except ApiException:
        return {}
    return dict(pod.metadata.labels or {})


def _pod_annotations(core_v1: client.CoreV1Api, name: str) -> dict[str, str]:
    return dict(_read_pod(core_v1, name).metadata.annotations or {})


def _metric_value(responder_url: str, name: str, labels: str) -> float:
    resp = httpx.get(f"{responder_url}/metrics", timeout=5.0)
    resp.raise_for_status()
    needle = f"{name}{{{labels}}}"
    for line in resp.text.splitlines():
        if line.startswith(needle):
            return float(line.rsplit(" ", 1)[1])
    return 0.0


# 1. e2e-auth -----------------------------------------------------------------
def test_auth_rejects_missing_token_and_oversize(
    post_event: Callable[..., httpx.Response],
    core_v1: client.CoreV1Api,
) -> None:
    pod = _require_target(core_v1)
    payload = make_payload("E2E Label", TARGET_NS, pod.metadata.name, short_container_id(pod))

    no_token = post_event(payload, token=None)
    assert no_token.status_code == 401

    oversize = dict(payload)
    oversize["output"] = "A" * 100_000  # > max_body_bytes (64 KiB)
    assert post_event(oversize).status_code == 413


# 2. e2e-protected ------------------------------------------------------------
def test_protected_namespace_pod_untouched(
    post_event: Callable[..., httpx.Response],
    core_v1: client.CoreV1Api,
    responder_url: str,
) -> None:
    pods = core_v1.list_namespaced_pod(
        "monitoring", label_selector="app.kubernetes.io/name=e2e-monitoring"
    )
    mon = next(p for p in _items(pods) if p.status.phase == "Running")
    metric = ("kestrel_events_ignored_total", 'reason="protected_namespace"')
    before = _metric_value(responder_url, *metric)

    payload = make_payload(
        "E2E Terminate", "monitoring", mon.metadata.name, short_container_id(mon)
    )
    assert post_event(payload).status_code == 202

    # The event is rejected before any action: the metric rises and the pod is never touched.
    assert wait_until(lambda: _metric_value(responder_url, *metric) > before)
    after = _read_pod(core_v1, mon.metadata.name, "monitoring")
    labels = after.metadata.labels or {}
    annotations = after.metadata.annotations or {}
    assert FLAGGED_LABEL not in labels
    assert QUARANTINE_LABEL not in labels
    assert not any(k.startswith("kestrel.io/") for k in annotations)


# 3. e2e-dry-run --------------------------------------------------------------
def test_dry_run_changes_nothing(
    post_event: Callable[..., httpx.Response],
    core_v1: client.CoreV1Api,
    networking_v1: client.NetworkingV1Api,
) -> None:
    pod = _require_target(core_v1)
    name = pod.metadata.name

    payload = make_payload("E2E DryRun", TARGET_NS, name, short_container_id(pod))
    assert post_event(payload).status_code == 202

    # Dry-run does nothing; give the worker time, then assert the pod and namespace are unchanged.
    assert not wait_until(lambda: FLAGGED_LABEL in _pod_labels(core_v1, name), timeout=10.0), (
        "dry-run must not add the flagged label"
    )
    nps = networking_v1.list_namespaced_network_policy(TARGET_NS)
    assert all(np.metadata.name != QUARANTINE_POLICY for np in _items(nps))


# 4. e2e-label ----------------------------------------------------------------
def test_label_flags_pod(
    post_event: Callable[..., httpx.Response],
    core_v1: client.CoreV1Api,
) -> None:
    pod = _require_target(core_v1)
    name = pod.metadata.name

    payload = make_payload("E2E Label", TARGET_NS, name, short_container_id(pod))
    assert post_event(payload).status_code == 202

    assert wait_until(lambda: FLAGGED_LABEL in _pod_labels(core_v1, name)), "pod not flagged"
    annotations = _pod_annotations(core_v1, name)
    assert INCIDENT_ANNOTATION in annotations
    assert RULE_ANNOTATION in annotations


# 5. e2e-evidence -------------------------------------------------------------
def test_evidence_collected_and_verified(
    post_event: Callable[..., httpx.Response],
    core_v1: client.CoreV1Api,
) -> None:
    pod = _require_target(core_v1)
    name = pod.metadata.name

    payload = make_payload("E2E Evidence", TARGET_NS, name, short_container_id(pod))
    resp = post_event(payload)
    assert resp.status_code == 202
    incident_id = resp.json()["incident_id"]

    assert wait_until(lambda: EVIDENCE_DIGEST_ANNOTATION in _pod_annotations(core_v1, name)), (
        "evidence digest annotation not set"
    )
    annotated_digest = _pod_annotations(core_v1, name)[EVIDENCE_DIGEST_ANNOTATION]

    # Read the bundle through the read-only reader pod and verify it against the audit/annotation.
    kubectl("-n", "kestrel", "apply", "-f", str(EVIDENCE_READER))
    kubectl(
        "-n", "kestrel", "wait", "--for=condition=Ready", "pod/evidence-reader", "--timeout=120s"
    )
    bundle = f"/evidence/{TARGET_NS}/{name}/{incident_id}"
    try:
        listing = kubectl_exec("kestrel", "evidence-reader", f"ls -1 {bundle}").stdout
        assert "MANIFEST.sha256" in listing
        assert "collection.json" in listing
        verify = kubectl_exec(
            "kestrel", "evidence-reader", f"cd {bundle} && sha256sum -c MANIFEST.sha256"
        )
        assert "FAILED" not in verify.stdout
        digest = kubectl_exec(
            "kestrel", "evidence-reader", f"sha256sum {bundle}/MANIFEST.sha256 | cut -d' ' -f1"
        ).stdout.strip()
        assert digest == annotated_digest
    finally:
        kubectl(
            "-n",
            "kestrel",
            "delete",
            "pod",
            "evidence-reader",
            "--ignore-not-found",
            "--wait=false",
            check=False,
        )


# 6. e2e-isolate --------------------------------------------------------------
def test_isolate_quarantines_and_blocks_traffic(
    post_event: Callable[..., httpx.Response],
    core_v1: client.CoreV1Api,
    networking_v1: client.NetworkingV1Api,
) -> None:
    pod = _require_target(core_v1)
    name = pod.metadata.name
    pod_ip = pod.status.pod_ip

    # Baseline: the client can reach the target before isolation.
    baseline = kubectl_exec(
        TARGET_NS, "e2e-client", f"wget -T 3 -q -O- http://{pod_ip}:8080/", check=False
    )
    assert baseline.returncode == 0, "target unreachable before isolation"
    assert "ok" in baseline.stdout

    payload = make_payload("E2E Isolate", TARGET_NS, name, short_container_id(pod))
    assert post_event(payload).status_code == 202

    # The quarantine NetworkPolicy appears and the pod is labelled and detached.
    assert wait_until(lambda: _np_exists(networking_v1)), "quarantine NetworkPolicy not created"
    assert wait_until(lambda: QUARANTINE_LABEL in _pod_labels(core_v1, name))

    np = next(
        n
        for n in _items(networking_v1.list_namespaced_network_policy(TARGET_NS))
        if n.metadata.name == QUARANTINE_POLICY
    )
    assert np.spec.pod_selector.match_labels == {QUARANTINE_LABEL: "true"}
    assert set(np.spec.policy_types) == {"Ingress", "Egress"}
    assert not np.spec.ingress  # deny all: no ingress rule
    assert not np.spec.egress  # deny all: no egress rule

    assert ORIGINAL_LABELS_ANNOTATION in _pod_annotations(core_v1, name)
    # Detach removed the app label, so the ReplicaSet made a replacement.
    assert wait_until(lambda: _replacement_exists(core_v1, name)), "no replacement pod"

    # Traffic: the quarantine policy should block the client (only when the CNI enforces policy).
    after = kubectl_exec(
        TARGET_NS, "e2e-client", f"wget -T 3 -q -O- http://{pod_ip}:8080/", check=False
    )
    if after.returncode == 0:
        pytest.skip(
            "CNI (kindnet) does not enforce NetworkPolicy; traffic isolation is verified in the "
            "lab (TC-ISO, S3-08). Object-level isolation asserted above."
        )
    assert after.returncode != 0  # connection blocked


def _np_exists(networking_v1: client.NetworkingV1Api) -> bool:
    nps = networking_v1.list_namespaced_network_policy(TARGET_NS)
    return any(np.metadata.name == QUARANTINE_POLICY for np in _items(nps))


def _replacement_exists(core_v1: client.CoreV1Api, old_name: str) -> bool:
    pod = current_target_pod(core_v1)
    return pod is not None and pod.metadata.name != old_name


# 7. e2e-terminate ------------------------------------------------------------
def test_terminate_deletes_pod(
    post_event: Callable[..., httpx.Response],
    core_v1: client.CoreV1Api,
) -> None:
    pod = _require_target(core_v1)
    name = pod.metadata.name

    payload = make_payload("E2E Terminate", TARGET_NS, name, short_container_id(pod))
    assert post_event(payload).status_code == 202

    assert wait_until(lambda: _pod_gone(core_v1, name)), "pod was not terminated"

    events = core_v1.list_namespaced_event(TARGET_NS, field_selector=f"involvedObject.name={name}")
    assert any(e.reason == "KestrelTerminated" for e in _items(events))
    # terminate only runs after evidence, so the replacement keeps the workload available.
    assert wait_until(lambda: current_target_pod(core_v1) is not None)


def _pod_gone(core_v1: client.CoreV1Api, name: str) -> bool:
    try:
        pod = _read_pod(core_v1, name)
    except ApiException as exc:
        return bool(exc.status == 404)
    return pod.metadata.deletion_timestamp is not None
