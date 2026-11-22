"""Atomic, bounded evidence collection on the PVC (FR-ACT-04).

Everything is written under ``<root>/.tmp/<incident-id>/`` first, fsynced, then renamed into
place at ``<root>/<namespace>/<pod>/<incident-id>/``, so a half-written collection never looks
complete. A per-file log cap and a total byte budget bound the size; truncations and per-item
errors are recorded in ``collection.json`` rather than hidden. ``MANIFEST.sha256`` lists every
other file's digest in ``sha256sum -c`` form, and the SHA-256 of that manifest is the value
propagated to the audit record, the pod annotation, the Event and Discord.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

COLLECTOR_VERSION = "1"
MANIFEST_NAME = "MANIFEST.sha256"


def _apply_mode(path: Path, mode: int) -> None:
    # Best effort: hardening the modes is not portable (Windows) and must not fail a collection.
    with contextlib.suppress(OSError):
        path.chmod(mode)


class EvidenceCollector:
    def __init__(
        self,
        root: Path,
        *,
        namespace: str,
        pod: str,
        incident_id: str,
        max_log_bytes: int,
        max_total_bytes: int,
        deadline_seconds: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
        file_mode: int = 0o440,
        dir_mode: int = 0o550,
    ) -> None:
        self.root = root
        self.namespace = namespace
        self.pod = pod
        self.incident_id = incident_id
        self.max_log_bytes = max_log_bytes
        self.max_total_bytes = max_total_bytes
        self.deadline_seconds = deadline_seconds
        self._clock = clock
        self._file_mode = file_mode
        self._dir_mode = dir_mode

        self._tmp = root / ".tmp" / incident_id
        self._final = root / namespace / pod / incident_id
        self._bytes = 0
        self._files: list[str] = []
        self._start = clock()
        self._started_at = datetime.now(UTC)
        self.truncated: list[str] = []
        self.errors: list[dict[str, str]] = []

    @property
    def final_dir(self) -> Path:
        return self._final

    @property
    def already_collected(self) -> bool:
        return self._final.exists()

    def existing_digest(self) -> str:
        return hashlib.sha256((self._final / MANIFEST_NAME).read_bytes()).hexdigest()

    def start(self) -> None:
        self._tmp.mkdir(parents=True, exist_ok=False)
        (self._tmp / "logs").mkdir()

    @property
    def remaining_budget(self) -> int:
        return max(0, self.max_total_bytes - self._bytes)

    @property
    def deadline_exceeded(self) -> bool:
        return (self._clock() - self._start) >= self.deadline_seconds

    def add_json(self, relpath: str, obj: Any) -> None:
        data = json.dumps(obj, indent=2, sort_keys=True, default=str).encode("utf-8")
        self._write(relpath, data)

    def add_log(self, relpath: str, text: str) -> bool:
        """Write a log, capped at the per-log limit and the remaining budget. Returns truncated?"""
        raw = text.encode("utf-8")
        cap = min(self.max_log_bytes, self.remaining_budget)
        truncated = len(raw) > cap
        self._write(relpath, raw[:cap])
        if truncated:
            self.truncated.append(relpath)
        return truncated

    def record_error(self, item: str, error: str) -> None:
        self.errors.append({"item": item, "error": error})

    def finalize(self, *, pod_uid: str | None, node: str | None) -> str:
        self.add_json(
            "collection.json",
            {
                "collector_version": COLLECTOR_VERSION,
                "incident_id": self.incident_id,
                "namespace": self.namespace,
                "pod": self.pod,
                "pod_uid": pod_uid,
                "node": node,
                "started_at": self._started_at.isoformat().replace("+00:00", "Z"),
                "ended_at": datetime.now(UTC).isoformat().replace("+00:00", "Z"),
                "total_bytes": self._bytes,
                "truncated": sorted(self.truncated),
                "errors": self.errors,
            },
        )
        manifest = "".join(
            f"{hashlib.sha256((self._tmp / rel).read_bytes()).hexdigest()}  {rel}\n"
            for rel in sorted(self._files)
        ).encode("utf-8")
        (self._tmp / MANIFEST_NAME).write_bytes(manifest)
        digest = hashlib.sha256(manifest).hexdigest()
        self._commit()
        return digest

    def _write(self, relpath: str, data: bytes) -> None:
        path = self._tmp / relpath
        path.write_bytes(data)
        self._bytes += len(data)
        self._files.append(relpath)

    def _commit(self) -> None:
        for path in sorted(self._tmp.rglob("*")):
            if path.is_file():
                _fsync(path)
                _apply_mode(path, self._file_mode)
        self._final.parent.mkdir(parents=True, exist_ok=True)
        os.replace(self._tmp, self._final)
        _apply_mode(self._final, self._dir_mode)


def _fsync(path: Path) -> None:
    # Durability so a crash cannot leave a torn file; best effort, since fsync on a read-only handle
    # is not portable (Windows). Atomicity comes from the rename, not from fsync.
    try:
        fd = os.open(path, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:  # pragma: no cover - platform dependent
        pass
