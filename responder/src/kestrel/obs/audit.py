"""The audit record (FR-AUD-01), section 8 of the design.

One JSON line per action, plus one per rejected incident, emitted through the JSON logger with
``log_type: "audit"``. Kept separate from app logs so a pipeline can route them to their own
sink. The record is a plain value built by the pipeline; ``emit_audit`` is the only side effect.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass, field

audit_logger = logging.getLogger("kestrel.audit")

_AUDIT_LOG_TYPE = "audit"


@dataclass(frozen=True)
class AuditEvent:
    rule: str
    priority: str
    time: str  # RFC 3339 nanoseconds, as Falco sent it
    source: str


@dataclass(frozen=True)
class AuditTarget:
    namespace: str
    pod: str
    pod_uid: str | None = None
    container_id: str | None = None


@dataclass(frozen=True)
class AuditLatency:
    pipeline_s: float
    detection_to_response_s: float | None = None


@dataclass(frozen=True)
class AuditRecord:
    incident_id: str
    event: AuditEvent
    target: AuditTarget
    action: str
    result: str
    dry_run: bool
    policy_rule: str | None = None
    detail: str = ""
    data: dict[str, object] = field(default_factory=dict)
    latency: AuditLatency | None = None

    def to_dict(self) -> dict[str, object]:
        """The audit payload, minus ``ts``/``log_type`` which the JSON formatter adds."""
        record: dict[str, object] = {
            "incident_id": self.incident_id,
            "event": {
                "rule": self.event.rule,
                "priority": self.event.priority,
                "time": self.event.time,
                "source": self.event.source,
            },
            "target": {
                "namespace": self.target.namespace,
                "pod": self.target.pod,
                "pod_uid": self.target.pod_uid,
                "container_id": self.target.container_id,
            },
            "policy_rule": self.policy_rule,
            "action": self.action,
            "result": self.result,
            "dry_run": self.dry_run,
            "detail": self.detail,
            "data": self.data,
        }
        if self.latency is not None:
            record["latency"] = {
                "pipeline_s": self.latency.pipeline_s,
                "detection_to_response_s": self.latency.detection_to_response_s,
            }
        return record


def emit_audit(record: AuditRecord) -> None:
    payload = {"log_type": _AUDIT_LOG_TYPE, **record.to_dict()}
    audit_logger.info("audit", extra={"extra_fields": payload})
