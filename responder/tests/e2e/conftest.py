"""Fixtures for the e2e suite (testing-and-ci section 3).

These tests run against a real cluster (kind in CI, see infra/kind/) that infra/kind/setup.sh has
already provisioned: the chart installed with the dryRun:false e2e policy, and the e2e-target,
monitoring, fake-discord and e2e-client workloads up. They are marked ``e2e`` and excluded from the
default run (``-m 'not e2e'``).

The suite reaches the responder over a ``kubectl port-forward`` (its own NetworkPolicy is disabled
in the e2e values) and reads cluster state with the official Kubernetes client loaded from the
ambient kubeconfig. Nothing here mutates the chart; tests drive behaviour only by POSTing synthetic
Falco events, exactly as Falcosidekick would. Test-only helpers live in test_e2e.py; this module
holds the fixtures pytest injects.
"""

from __future__ import annotations

import base64
import json
import socket
import subprocess
import time
from collections.abc import Callable, Iterator
from typing import Any

import httpx
import pytest
from kubernetes import client, config

RESPONDER_NS = "kestrel"
RESPONDER_SVC = "kestrel-responder"
RESPONDER_PORT = 8080
WEBHOOK_PATH = "/v1/events/falco"
TOKEN_HEADER = "X-Kestrel-Token"


def _free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


@pytest.fixture(scope="session", autouse=True)
def _load_kubeconfig() -> None:
    config.load_kube_config()  # type: ignore[no-untyped-call]


@pytest.fixture(scope="session")
def core_v1() -> client.CoreV1Api:
    return client.CoreV1Api()


@pytest.fixture(scope="session")
def networking_v1() -> client.NetworkingV1Api:
    return client.NetworkingV1Api()


@pytest.fixture(scope="session")
def webhook_token(core_v1: client.CoreV1Api) -> str:
    """The shared webhook token, read back from the Secret setup.sh created."""
    secret: Any = core_v1.read_namespaced_secret("kestrel-webhook-token", RESPONDER_NS)
    raw = secret.data["webhook-token"]
    return base64.b64decode(raw).decode("utf-8")


@pytest.fixture(scope="session")
def responder_url() -> Iterator[str]:
    """Port-forward to the responder Service and yield its base URL."""
    local = _free_port()
    proc = subprocess.Popen(
        [
            "kubectl",
            "-n",
            RESPONDER_NS,
            "port-forward",
            f"svc/{RESPONDER_SVC}",
            f"{local}:{RESPONDER_PORT}",
        ],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    url = f"http://127.0.0.1:{local}"
    try:
        _wait_for_healthz(url, proc)
        yield url
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


def _wait_for_healthz(url: str, proc: subprocess.Popen[bytes], timeout: float = 30.0) -> None:
    deadline = time.monotonic() + timeout
    last_err: Exception | None = None
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            raise RuntimeError(f"port-forward exited early with code {proc.returncode}")
        try:
            resp = httpx.get(f"{url}/healthz", timeout=2.0)
            if resp.status_code == 200:
                return
        except httpx.HTTPError as exc:  # not up yet
            last_err = exc
        time.sleep(0.5)
    raise RuntimeError(f"responder /healthz not ready within {timeout}s: {last_err}")


@pytest.fixture
def http() -> Iterator[httpx.Client]:
    with httpx.Client(timeout=10.0) as c:
        yield c


@pytest.fixture
def post_event(
    http: httpx.Client, responder_url: str, webhook_token: str
) -> Callable[..., httpx.Response]:
    """POST a Falco payload to the webhook. ``token`` defaults to the real token; pass None to omit
    the header, or another value to send it verbatim. Returns the raw response."""

    def _post(payload: dict[str, Any], *, token: str | None = "") -> httpx.Response:
        headers = {}
        effective = webhook_token if token == "" else token
        if effective is not None:
            headers[TOKEN_HEADER] = effective
        url = f"{responder_url}{WEBHOOK_PATH}"
        return http.post(url, content=json.dumps(payload), headers=headers)

    return _post
