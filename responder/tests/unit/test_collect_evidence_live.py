import contextlib
import itertools
import json
import shutil
import tempfile
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import pytest

from kestrel.actions.base import ActionContext, ActionResult
from kestrel.actions.collect_evidence import CollectEvidenceAction
from kestrel.k8s.errors import KubernetesError, LogUnavailableError
from kestrel.k8s.gateways import PodSnapshot
from kestrel.models.falco import FalcoEvent
from kestrel.models.incident import Incident
from kestrel.models.policy import Defaults

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


@pytest.fixture
def root() -> Iterator[Path]:
    # The collector leaves the evidence tree read-only (0o550 dirs / 0o440 files); on POSIX,
    # removing a dir's entries needs write on that dir, so make the whole tree writable again
    # before rmtree (Windows ignores these modes).
    d = Path(tempfile.mkdtemp())
    yield d
    for p in (d, *d.rglob("*")):
        with contextlib.suppress(OSError):
            p.chmod(0o700)
    shutil.rmtree(d, ignore_errors=True)


def make_incident() -> Incident:
    data = json.loads((FIXTURES / "02-sensitive-file.json").read_text())
    return Incident.from_event(FalcoEvent.model_validate(data))


POD_MANIFEST: dict[str, Any] = {
    "metadata": {"name": "web-0", "namespace": "vuln-app", "uid": "uid-1"},
    "spec": {"nodeName": "node-1", "containers": [{"name": "app"}, {"name": "sidecar"}]},
    "status": {},
}


class FakeSource:
    def __init__(
        self,
        *,
        manifest: dict[str, Any] | None = None,
        events: list[dict[str, Any]] | None = None,
        events_exc: Exception | None = None,
        log_text: str = "log line\n",
        previous_unavailable: bool = True,
        current_log_exc: Exception | None = None,
    ) -> None:
        self.manifest = manifest
        self.events = events if events is not None else [{"reason": "Started"}]
        self.events_exc = events_exc
        self.log_text = log_text
        self.previous_unavailable = previous_unavailable
        self.current_log_exc = current_log_exc
        self.log_calls: list[tuple[str, bool]] = []

    def get_pod_manifest(self, namespace: str, name: str) -> dict[str, Any] | None:
        return self.manifest

    def list_pod_events(self, namespace: str, pod: str, uid: str) -> list[dict[str, Any]]:
        if self.events_exc is not None:
            raise self.events_exc
        return self.events

    def read_log(
        self, namespace: str, pod: str, container: str, *, previous: bool, limit_bytes: int
    ) -> str:
        self.log_calls.append((container, previous))
        if not previous and self.current_log_exc is not None:
            raise self.current_log_exc
        if previous and self.previous_unavailable:
            raise LogUnavailableError("no previous")
        return self.log_text


class FakePodGateway:
    def __init__(self, patch_error: Exception | None = None) -> None:
        self.patch_error = patch_error
        self.patches: list[dict[str, Any]] = []

    def get_pod(self, namespace: str, name: str) -> PodSnapshot | None:  # pragma: no cover
        raise NotImplementedError

    def patch_pod(self, namespace: str, name: str, patch: dict[str, Any]) -> None:
        if self.patch_error is not None:
            raise self.patch_error
        self.patches.append(patch)

    def json_patch_pod(
        self, namespace: str, name: str, ops: list[dict[str, Any]]
    ) -> None:  # pragma: no cover
        raise NotImplementedError

    def delete_pod(self, namespace: str, name: str, uid: str) -> None:  # pragma: no cover
        raise NotImplementedError


class FakeEvents:
    def __init__(self) -> None:
        self.events: list[tuple[str, str]] = []

    def record(self, pod: PodSnapshot, reason: str, message: str, *, warning: bool = False) -> None:
        self.events.append((reason, message))


def snapshot() -> PodSnapshot:
    return PodSnapshot(
        namespace="vuln-app",
        name="web-0",
        uid="uid-1",
        node_name="node-1",
        labels={},
        annotations={},
        container_ids=frozenset(),
    )


def ctx(
    root: Path,
    source: FakeSource,
    pods: FakePodGateway,
    events: FakeEvents,
    *,
    dry_run: bool = False,
) -> ActionContext:
    counter = itertools.count(1)
    return ActionContext(
        incident=make_incident(),
        dry_run=dry_run,
        defaults=Defaults(),
        policy_rule="r",
        pod_uid="uid-1",
        pod=snapshot(),
        pod_gateway=pods,
        evidence_source=source,
        evidence_dir=root,
        events=events,
        clock=lambda: next(counter),
    )


def final_dir(root: Path, incident: Incident) -> Path:
    return root / incident.namespace / incident.pod / incident.id


def test_collects_all_items_and_annotates(root: Path) -> None:
    source, pods, events = FakeSource(manifest=POD_MANIFEST), FakePodGateway(), FakeEvents()
    c = ctx(root, source, pods, events)
    outcome = CollectEvidenceAction().run(c, [])

    assert outcome.result is ActionResult.SUCCESS
    digest = outcome.data["manifest_sha256"]
    assert len(digest) == 64

    final = final_dir(root, c.incident)
    for name in (
        "falco-event.json",
        "pod.json",
        "events.json",
        "collection.json",
        "MANIFEST.sha256",
    ):
        assert (final / name).exists()
    assert (final / "logs" / "app.log").exists()
    assert (final / "logs" / "sidecar.log").exists()

    # pod annotated with the digest
    assert pods.patches[0]["metadata"]["annotations"]["kestrel.io/evidence-sha256"] == digest
    assert events.events[0][0] == "KestrelEvidenceCollected"
    # previous-log unavailability is recorded, not fatal
    meta = json.loads((final / "collection.json").read_text())
    assert any(e["error"] == "not_available" for e in meta["errors"])


def test_missing_pod_manifest_records_error_and_skips_logs(root: Path) -> None:
    source = FakeSource(manifest=None)
    pods, events = FakePodGateway(), FakeEvents()
    c = ctx(root, source, pods, events)
    outcome = CollectEvidenceAction().run(c, [])
    assert outcome.result is ActionResult.SUCCESS  # still a collection
    assert source.log_calls == []  # no container names -> no log reads
    meta = json.loads((final_dir(root, c.incident) / "collection.json").read_text())
    assert any(e["error"] == "pod_not_found" for e in meta["errors"])


def test_events_error_is_recorded(root: Path) -> None:
    source = FakeSource(manifest=POD_MANIFEST, events_exc=KubernetesError("forbidden", status=403))
    c = ctx(root, source, FakePodGateway(), FakeEvents())
    outcome = CollectEvidenceAction().run(c, [])
    assert outcome.result is ActionResult.SUCCESS
    meta = json.loads((final_dir(root, c.incident) / "collection.json").read_text())
    assert any(e["item"] == "events.json" for e in meta["errors"])


def test_annotation_failure_does_not_fail_collection(root: Path) -> None:
    pods = FakePodGateway(patch_error=KubernetesError("conflict", status=409))
    outcome = CollectEvidenceAction().run(
        ctx(root, FakeSource(manifest=POD_MANIFEST), pods, FakeEvents()), []
    )
    assert outcome.result is ActionResult.SUCCESS  # annotate best-effort


def test_idempotent_rerun_returns_existing_digest(root: Path) -> None:
    source, events = FakeSource(manifest=POD_MANIFEST), FakeEvents()
    c = ctx(root, source, FakePodGateway(), events)
    first = CollectEvidenceAction().run(c, [])
    # A second context for the same incident id (same namespace/pod/id).
    c2 = ActionContext(
        incident=c.incident,
        dry_run=False,
        defaults=Defaults(),
        policy_rule="r",
        pod_uid="uid-1",
        pod=snapshot(),
        pod_gateway=FakePodGateway(),
        evidence_source=FakeSource(manifest=POD_MANIFEST),
        evidence_dir=root,
        events=FakeEvents(),
        clock=lambda: 0,
    )
    second = CollectEvidenceAction().run(c2, [])
    assert second.result is ActionResult.SUCCESS
    assert second.data["manifest_sha256"] == first.data["manifest_sha256"]
    assert "already collected" in second.detail


def test_read_log_kubernetes_error_is_recorded(root: Path) -> None:
    source = FakeSource(manifest=POD_MANIFEST, current_log_exc=KubernetesError("boom", status=500))
    c = ctx(root, source, FakePodGateway(), FakeEvents())
    outcome = CollectEvidenceAction().run(c, [])
    assert outcome.result is ActionResult.SUCCESS
    meta = json.loads((final_dir(root, c.incident) / "collection.json").read_text())
    assert any("app.log" in e["item"] for e in meta["errors"])


def test_deadline_exceeded_stops_log_collection(root: Path) -> None:
    source = FakeSource(manifest=POD_MANIFEST)
    # Clock jumps past the (min 1s) deadline after the collector records its start time.
    wall = iter([0.0, 100.0, 100.0, 100.0])
    counter = itertools.count(1)
    c = ActionContext(
        incident=make_incident(),
        dry_run=False,
        defaults=Defaults(),
        policy_rule="r",
        pod_uid="uid-1",
        pod=snapshot(),
        pod_gateway=FakePodGateway(),
        evidence_source=source,
        evidence_dir=root,
        events=FakeEvents(),
        clock=lambda: next(counter),
        evidence_clock=lambda: next(wall),
    )
    outcome = CollectEvidenceAction().run(c, [])
    assert outcome.result is ActionResult.SUCCESS
    assert source.log_calls == []  # broke before reading any log
    meta = json.loads((final_dir(root, c.incident) / "collection.json").read_text())
    assert any(e["error"] == "deadline_exceeded" for e in meta["errors"])


def test_write_failure_returns_failed(root: Path) -> None:
    blocker = root / "blocker"
    blocker.write_text("not a directory")  # evidence_dir points at a file -> mkdir raises OSError
    source = FakeSource(manifest=POD_MANIFEST)
    c = ctx(blocker, source, FakePodGateway(), FakeEvents())
    outcome = CollectEvidenceAction().run(c, [])
    assert outcome.result is ActionResult.FAILED
    assert "evidence write failed" in outcome.detail


def test_success_without_pod_gateway_skips_annotation(root: Path) -> None:
    source, events = FakeSource(manifest=POD_MANIFEST), FakeEvents()
    counter = itertools.count(1)
    c = ActionContext(
        incident=make_incident(),
        dry_run=False,
        defaults=Defaults(),
        policy_rule="r",
        pod_uid="uid-1",
        pod=snapshot(),
        pod_gateway=None,
        evidence_source=source,
        evidence_dir=root,
        events=events,
        clock=lambda: next(counter),
    )
    outcome = CollectEvidenceAction().run(c, [])
    assert outcome.result is ActionResult.SUCCESS
    assert events.events[0][0] == "KestrelEvidenceCollected"


def test_dry_run_writes_nothing(root: Path) -> None:
    source, pods = FakeSource(manifest=POD_MANIFEST), FakePodGateway()
    outcome = CollectEvidenceAction().run(ctx(root, source, pods, FakeEvents(), dry_run=True), [])
    assert outcome.result is ActionResult.DRY_RUN
    assert list(root.iterdir()) == []
    assert pods.patches == []
