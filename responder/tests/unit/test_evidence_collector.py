import contextlib
import hashlib
import shutil
import sys
import tempfile
from collections.abc import Iterator
from pathlib import Path

import pytest

from kestrel.evidence.collector import MANIFEST_NAME, EvidenceCollector


@pytest.fixture
def root() -> Iterator[Path]:
    # Not pytest's tmp_path: the collector leaves the evidence tree read-only (0o550 dirs / 0o440
    # files), which breaks cleanup. On POSIX, removing a dir's entries needs write on that dir, so
    # make the whole tree writable again before rmtree (Windows ignores these modes).
    d = Path(tempfile.mkdtemp())
    yield d
    for p in (d, *d.rglob("*")):
        with contextlib.suppress(OSError):
            p.chmod(0o700)
    shutil.rmtree(d, ignore_errors=True)


def make(root: Path, **kw: object) -> EvidenceCollector:
    params: dict[str, object] = {
        "namespace": "vuln-app",
        "pod": "web-0",
        "incident_id": "inc-1",
        "max_log_bytes": 1000,
        "max_total_bytes": 10_000,
    }
    params.update(kw)
    return EvidenceCollector(root, **params)  # type: ignore[arg-type]


def test_collects_and_renames_atomically(root: Path) -> None:
    c = make(root)
    c.start()
    c.add_json("falco-event.json", {"rule": "r"})
    c.add_log("logs/app.log", "hello\n")
    digest = c.finalize(pod_uid="uid-1", node="node-1")

    final = root / "vuln-app" / "web-0" / "inc-1"
    assert final.is_dir()
    assert not (root / ".tmp" / "inc-1").exists()  # tmp renamed away
    assert (final / "falco-event.json").read_text() == '{\n  "rule": "r"\n}'
    assert (final / "logs" / "app.log").read_text() == "hello\n"
    assert digest == hashlib.sha256((final / MANIFEST_NAME).read_bytes()).hexdigest()


def test_manifest_lists_every_file_with_correct_hash(root: Path) -> None:
    c = make(root)
    c.start()
    c.add_json("falco-event.json", {"a": 1})
    c.finalize(pod_uid=None, node=None)

    final = root / "vuln-app" / "web-0" / "inc-1"
    lines = (final / MANIFEST_NAME).read_text().splitlines()
    manifest = {line.split("  ", 1)[1]: line.split("  ", 1)[0] for line in lines}
    assert MANIFEST_NAME not in manifest  # the manifest does not list itself
    for rel, digest in manifest.items():
        assert hashlib.sha256((final / rel).read_bytes()).hexdigest() == digest
    assert "collection.json" in manifest
    assert "falco-event.json" in manifest


def test_collection_json_records_metadata(root: Path) -> None:
    c = make(root)
    c.start()
    c.record_error("pod.json", "pod_not_found")
    c.finalize(pod_uid="uid-9", node="node-2")

    import json

    final = root / "vuln-app" / "web-0" / "inc-1"
    meta = json.loads((final / "collection.json").read_text())
    assert meta["pod_uid"] == "uid-9"
    assert meta["node"] == "node-2"
    assert meta["errors"] == [{"item": "pod.json", "error": "pod_not_found"}]
    assert meta["collector_version"] == "1"


def test_log_truncated_at_per_log_limit(root: Path) -> None:
    c = make(root, max_log_bytes=10)
    c.start()
    truncated = c.add_log("logs/app.log", "x" * 50)
    assert truncated is True
    c.finalize(pod_uid=None, node=None)
    final = root / "vuln-app" / "web-0" / "inc-1"
    assert (final / "logs" / "app.log").read_bytes() == b"x" * 10
    meta_truncated = "logs/app.log"
    import json

    assert meta_truncated in json.loads((final / "collection.json").read_text())["truncated"]


def test_total_budget_caps_later_writes(root: Path) -> None:
    c = make(root, max_log_bytes=1000, max_total_bytes=20)
    c.start()
    c.add_json("falco-event.json", {})  # consumes some budget ("{}" with indent -> a few bytes)
    assert c.remaining_budget < 20
    c.add_log("logs/a.log", "y" * 100)  # capped at remaining budget
    assert c.remaining_budget == 0
    truncated = c.add_log("logs/b.log", "z" * 5)  # no budget left
    assert truncated is True
    c.finalize(pod_uid=None, node=None)
    final = root / "vuln-app" / "web-0" / "inc-1"
    assert (final / "logs" / "b.log").read_bytes() == b""


def test_idempotent_second_run_reads_existing_digest(root: Path) -> None:
    first = make(root)
    first.start()
    first.add_json("falco-event.json", {"rule": "r"})
    digest = first.finalize(pod_uid=None, node=None)

    second = make(root)
    assert second.already_collected is True
    assert second.existing_digest() == digest


def test_deadline_exceeded_uses_injected_clock(root: Path) -> None:
    now = [0.0]
    c = make(root, deadline_seconds=5.0, clock=lambda: now[0])
    c.start()
    assert c.deadline_exceeded is False
    now[0] = 6.0
    assert c.deadline_exceeded is True


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX file modes")
def test_files_are_read_only_after_commit(root: Path) -> None:
    c = make(root)
    c.start()
    c.add_json("falco-event.json", {})
    c.finalize(pod_uid=None, node=None)
    final = root / "vuln-app" / "web-0" / "inc-1"
    mode = (final / "falco-event.json").stat().st_mode & 0o777
    assert mode == 0o440
