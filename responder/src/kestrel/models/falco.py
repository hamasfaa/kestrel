"""Model for the Falco alert payload forwarded by Falcosidekick.

Falco timestamps carry nanoseconds, but `datetime` only keeps microseconds, so the nanosecond epoch
is parsed separately and kept in `time_ns` for latency math. Namespace, pod and container ids are
validated so attacker-controlled values cannot escape evidence paths.
"""

from __future__ import annotations

import re
from datetime import datetime
from enum import IntEnum
from typing import Any

from pydantic import AwareDatetime, BaseModel, ConfigDict, field_validator, model_validator

# RFC 3339 with an optional fractional part of any length and a 'Z' or numeric offset.
_RFC3339 = re.compile(
    r"^(?P<base>\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})"
    r"(?:\.(?P<frac>\d+))?"
    r"(?P<tz>Z|[+-]\d{2}:\d{2})$"
)

# DNS-1123 subdomain (Kubernetes namespace and pod names). Bounds evidence path components.
_DNS1123 = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?(\.[a-z0-9]([-a-z0-9]*[a-z0-9])?)*$")
_DNS1123_MAXLEN = 253

# Falco's container.id is a short hex prefix of the runtime container id.
_CONTAINER_ID = re.compile(r"^[0-9a-f]{12,64}$")


class Priority(IntEnum):
    """Falco priorities, ordered so a minimum-priority comparison is a numeric `>=`."""

    DEBUG = 0
    INFORMATIONAL = 1
    NOTICE = 2
    WARNING = 3
    ERROR = 4
    CRITICAL = 5
    ALERT = 6
    EMERGENCY = 7

    @classmethod
    def parse(cls, value: object) -> Priority:
        if isinstance(value, Priority):
            return value
        if isinstance(value, int) and not isinstance(value, bool):
            return cls(value)
        if isinstance(value, str):
            try:
                return cls[value.strip().upper()]
            except KeyError as exc:
                raise ValueError(f"unknown Falco priority: {value!r}") from exc
        raise ValueError(f"unknown Falco priority: {value!r}")


def parse_rfc3339_nanos(value: str) -> tuple[datetime, int]:
    """Return an aware datetime (microsecond resolution) and the full nanosecond epoch."""
    m = _RFC3339.match(value)
    if m is None:
        raise ValueError(f"not an RFC 3339 timestamp: {value!r}")
    tz = "+00:00" if m["tz"] == "Z" else m["tz"]
    frac = (m["frac"] or "")[:9].ljust(9, "0")
    frac_ns = int(frac)
    base = datetime.fromisoformat(f"{m['base']}{tz}")
    epoch_ns = int(base.timestamp()) * 1_000_000_000 + frac_ns
    dt = base.replace(microsecond=frac_ns // 1000)
    return dt, epoch_ns


OutputFieldValue = str | int | float | bool | None | list[Any]


class FalcoEvent(BaseModel):
    """A Falco alert forwarded by Falcosidekick. Unknown top-level fields (e.g. `uuid`) are kept."""

    model_config = ConfigDict(extra="allow", frozen=True)

    output: str
    priority: Priority
    rule: str
    time: AwareDatetime
    time_ns: int
    source: str
    tags: list[str] = []
    hostname: str | None = None
    output_fields: dict[str, OutputFieldValue] = {}

    @model_validator(mode="before")
    @classmethod
    def _derive_time_ns(cls, data: Any) -> Any:
        if isinstance(data, dict) and "time_ns" not in data:
            raw = data.get("time")
            if isinstance(raw, str):
                dt, ns = parse_rfc3339_nanos(raw)
                data = {**data, "time": dt, "time_ns": ns}
        return data

    @field_validator("priority", mode="before")
    @classmethod
    def _parse_priority(cls, value: object) -> Priority:
        return Priority.parse(value)

    @staticmethod
    def _valid_name(value: object) -> str | None:
        if isinstance(value, str) and len(value) <= _DNS1123_MAXLEN and _DNS1123.match(value):
            return value
        return None

    @property
    def namespace(self) -> str | None:
        """Pod namespace, or None if absent or not a valid Kubernetes name."""
        return self._valid_name(self.output_fields.get("k8s.ns.name"))

    @property
    def pod(self) -> str | None:
        """Pod name, or None if absent or not a valid Kubernetes name."""
        return self._valid_name(self.output_fields.get("k8s.pod.name"))

    @property
    def container_id(self) -> str | None:
        """Short container id, or None if absent or not a hex id."""
        value = self.output_fields.get("container.id")
        if isinstance(value, str) and _CONTAINER_ID.match(value):
            return value
        return None

    @property
    def has_pod_context(self) -> bool:
        return self.namespace is not None and self.pod is not None
