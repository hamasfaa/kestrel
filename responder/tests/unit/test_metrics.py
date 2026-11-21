from prometheus_client.parser import text_string_to_metric_families

from kestrel.obs.metrics import LATENCY_BUCKETS, Metrics


def sample_value(exposition: str, name: str, labels: dict[str, str]) -> float | None:
    for family in text_string_to_metric_families(exposition):
        for sample in family.samples:
            if sample.name == name and sample.labels == labels:
                return sample.value
    return None


def test_render_returns_prometheus_content_type() -> None:
    data, content_type = Metrics().render()
    assert content_type.startswith("text/plain")
    assert isinstance(data, bytes)


def test_counters_expose_total_series() -> None:
    m = Metrics()
    m.events_received.labels(rule="Shell in container", priority="NOTICE").inc()
    m.events_received.labels(rule="Shell in container", priority="NOTICE").inc()
    m.webhook_requests.labels(code="202").inc()
    text = m.render()[0].decode()
    assert (
        sample_value(
            text,
            "kestrel_events_received_total",
            {"rule": "Shell in container", "priority": "NOTICE"},
        )
        == 2.0
    )
    assert sample_value(text, "kestrel_webhook_requests_total", {"code": "202"}) == 1.0


def test_no_label_counter_and_gauges() -> None:
    m = Metrics()
    m.isolation_partial.inc()
    m.queue_depth.set(5)
    m.rate_limiter_tokens.set(3)
    m.dry_run.set(1)
    text = m.render()[0].decode()
    assert sample_value(text, "kestrel_isolation_partial_total", {}) == 1.0
    assert sample_value(text, "kestrel_queue_depth", {}) == 5.0
    assert sample_value(text, "kestrel_dry_run", {}) == 1.0


def test_latency_histogram_buckets() -> None:
    m = Metrics()
    m.pipeline_latency.labels(rule="r").observe(0.3)
    text = m.render()[0].decode()
    # 0.3 falls in the <=0.5 bucket but not <=0.25.
    assert (
        sample_value(text, "kestrel_pipeline_latency_seconds_bucket", {"rule": "r", "le": "0.5"})
        == 1.0
    )
    assert (
        sample_value(text, "kestrel_pipeline_latency_seconds_bucket", {"rule": "r", "le": "0.25"})
        == 0.0
    )
    assert sample_value(text, "kestrel_pipeline_latency_seconds_count", {"rule": "r"}) == 1.0


def test_separate_instances_do_not_share_state() -> None:
    a, b = Metrics(), Metrics()
    a.isolation_partial.inc()
    assert sample_value(b.render()[0].decode(), "kestrel_isolation_partial_total", {}) == 0.0


def test_buckets_are_the_documented_set() -> None:
    assert LATENCY_BUCKETS == (0.05, 0.1, 0.25, 0.5, 1.0, 2.0, 5.0, 10.0, 30.0, 60.0)
