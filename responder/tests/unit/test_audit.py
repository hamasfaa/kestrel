import json
import logging
from io import StringIO

from kestrel.obs.audit import (
    AuditEvent,
    AuditLatency,
    AuditRecord,
    AuditTarget,
    audit_logger,
    emit_audit,
)
from kestrel.obs.logging import JsonFormatter


def make_record(latency: AuditLatency | None = None) -> AuditRecord:
    return AuditRecord(
        incident_id="inc-1",
        event=AuditEvent(
            rule="Drift", priority="Critical", time="2026-11-21T04:15:02.9Z", source="syscall"
        ),
        target=AuditTarget(namespace="vuln-app", pod="web-0", pod_uid="uid-1", container_id="abc"),
        action="isolate",
        result="partial",
        dry_run=False,
        policy_rule="container-drift",
        detail="residual allow policies: allow-from-ingress",
        latency=latency,
    )


def test_to_dict_shape() -> None:
    record = make_record(latency=AuditLatency(pipeline_s=0.084, detection_to_response_s=1.932))
    data = record.to_dict()
    assert data["incident_id"] == "inc-1"
    assert data["event"] == {
        "rule": "Drift",
        "priority": "Critical",
        "time": "2026-11-21T04:15:02.9Z",
        "source": "syscall",
    }
    assert data["target"] == {
        "namespace": "vuln-app",
        "pod": "web-0",
        "pod_uid": "uid-1",
        "container_id": "abc",
    }
    assert data["result"] == "partial"
    assert data["latency"] == {"pipeline_s": 0.084, "detection_to_response_s": 1.932}


def test_to_dict_omits_latency_when_absent() -> None:
    assert "latency" not in make_record().to_dict()


def test_emit_audit_logs_one_json_line_with_audit_type() -> None:
    buffer = StringIO()
    handler = logging.StreamHandler(buffer)
    handler.setFormatter(JsonFormatter())
    audit_logger.addHandler(handler)
    audit_logger.setLevel(logging.INFO)
    audit_logger.propagate = False
    try:
        emit_audit(make_record())
    finally:
        audit_logger.removeHandler(handler)

    parsed = json.loads(buffer.getvalue().strip())
    assert parsed["log_type"] == "audit"
    assert parsed["incident_id"] == "inc-1"
    assert parsed["action"] == "isolate"
    assert parsed["target"]["namespace"] == "vuln-app"
