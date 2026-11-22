"""Kubernetes client construction. In-cluster config only; the responder always runs as a pod.

Kept trivial and isolated so the rest of the package depends on ``CoreV1Api``, not on how it was
built. Exercised in the cluster, not in unit tests.
"""

from __future__ import annotations

from kubernetes import client, config


def build_core_v1_api() -> client.CoreV1Api:  # pragma: no cover - needs in-cluster credentials
    config.load_incluster_config()  # type: ignore[no-untyped-call]
    return client.CoreV1Api()


def build_networking_v1_api() -> client.NetworkingV1Api:  # pragma: no cover - in-cluster only
    config.load_incluster_config()  # type: ignore[no-untyped-call]
    return client.NetworkingV1Api()
