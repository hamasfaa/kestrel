"""Prometheus metrics (NFR-OBS-01), section 9 of the design.

All collectors live on one `Metrics` instance with its own registry, so the app owns a fresh set and
tests never collide on the global default registry. Labels are deliberately low-cardinality: `rule`
is bounded by the installed rule set, and pod and namespace are never labels.
"""

from __future__ import annotations

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    generate_latest,
)

# Shared across the latency histograms, spanning sub-second detections to the 60s evidence timeout.
LATENCY_BUCKETS = (0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0)


class Metrics:
    def __init__(self, registry: CollectorRegistry | None = None) -> None:
        self.registry = registry if registry is not None else CollectorRegistry()
        reg = self.registry

        self.events_received = Counter(
            "kestrel_events_received",
            "Valid, authenticated Falco events.",
            ["rule", "priority"],
            registry=reg,
        )
        self.events_deduplicated = Counter(
            "kestrel_events_deduplicated",
            "Events dropped as duplicates within the dedup window.",
            ["rule"],
            registry=reg,
        )
        self.events_ignored = Counter(
            "kestrel_events_ignored",
            "Events rejected before action (protected/untargeted namespace, mismatch, no policy).",
            ["reason"],
            registry=reg,
        )
        self.events_dropped = Counter(
            "kestrel_events_dropped",
            "Events never processed.",
            ["reason"],  # queue_full, shutdown
            registry=reg,
        )
        self.webhook_requests = Counter(
            "kestrel_webhook_requests",
            "Webhook responses by HTTP status code.",
            ["code"],
            registry=reg,
        )
        self.actions = Counter(
            "kestrel_actions",
            "Action outcomes.",
            ["action", "result"],
            registry=reg,
        )
        self.isolation_partial = Counter(
            "kestrel_isolation_partial",
            "Isolations left partial by a residual allow policy.",
            registry=reg,
        )

        self.pipeline_latency = Histogram(
            "kestrel_pipeline_latency_seconds",
            "received_ns - event.time_ns.",
            ["rule"],
            buckets=LATENCY_BUCKETS,
            registry=reg,
        )
        self.detection_to_response = Histogram(
            "kestrel_detection_to_response_seconds",
            "outcome.finished_ns - event.time_ns, for success and partial.",
            ["action", "rule"],
            buckets=LATENCY_BUCKETS,
            registry=reg,
        )
        self.action_duration = Histogram(
            "kestrel_action_duration_seconds",
            "Time spent inside an action.",
            ["action"],
            buckets=LATENCY_BUCKETS,
            registry=reg,
        )

        self.queue_depth = Gauge("kestrel_queue_depth", "Current queue size.", registry=reg)
        self.rate_limiter_tokens = Gauge(
            "kestrel_rate_limiter_tokens", "Remaining rate-limiter tokens.", registry=reg
        )
        self.dry_run = Gauge("kestrel_dry_run", "1 when global dry-run is active.", registry=reg)

    def render(self) -> tuple[bytes, str]:
        """Prometheus exposition bytes and their content type, for the /metrics response."""
        return generate_latest(self.registry), CONTENT_TYPE_LATEST
