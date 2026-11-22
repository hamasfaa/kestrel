"""ASGI entrypoint for the server: ``uvicorn kestrel.asgi:app``.

Builds the application from environment settings and configures JSON logging once, at import time,
so uvicorn gets a ready ``app``. The live processor — which needs the in-cluster Kubernetes client,
the policy file and (optionally) the Discord client — is built lazily by ``_build_handler`` at
worker startup, not at import, so importing this module never touches a cluster. Tests use
``create_app`` directly and do not import this module as a side effect.
"""

from __future__ import annotations

from kestrel.config import Settings
from kestrel.main import Handler, create_app
from kestrel.obs.logging import configure_logging
from kestrel.obs.metrics import Metrics

settings = Settings()
configure_logging(settings.log_level)
metrics = Metrics()


def _build_handler() -> Handler:  # pragma: no cover - in-cluster only (real Kubernetes client)
    import httpx

    from kestrel.k8s.client import build_core_v1_api, build_networking_v1_api
    from kestrel.k8s.gateways import (
        CoreV1EventRecorder,
        CoreV1EvidenceSource,
        CoreV1NetworkPolicyGateway,
        CoreV1PodGateway,
    )
    from kestrel.notifier import DiscordNotifier
    from kestrel.pipeline.processor import Processor
    from kestrel.policy.loader import load_policy

    core = build_core_v1_api()
    networking = build_networking_v1_api()
    policy = load_policy(settings.policy_path)

    url = settings.resolved_discord_webhook_url()
    notifier = DiscordNotifier(url, httpx.Client()) if url else None

    metrics.dry_run.set(1.0 if settings.force_dry_run or policy.defaults.dry_run else 0.0)
    processor = Processor(
        settings=settings,
        policy=policy,
        metrics=metrics,
        pod_gateway=CoreV1PodGateway(core),
        netpol_gateway=CoreV1NetworkPolicyGateway(networking),
        evidence_source=CoreV1EvidenceSource(core),
        events=CoreV1EventRecorder(core),
        notifier=notifier,
    )
    return processor.handle


app = create_app(settings, metrics_registry=metrics, handler_factory=_build_handler)
