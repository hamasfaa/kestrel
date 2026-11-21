"""Response policy schema and load-time validation (V1..V8 in docs/policy-reference.md).

The policy is strict: unknown keys are errors (a typo like `dryrun` fails startup instead of being
ignored), and unsafe action orderings are rejected. Durations and sizes are parsed into seconds and
bytes. The four mandatory protected namespaces are always enforced, whatever the file says.
"""

from __future__ import annotations

import re
from enum import StrEnum
from typing import Annotated, Literal

from pydantic import (
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    field_validator,
    model_validator,
)
from pydantic.alias_generators import to_camel

from kestrel.models.falco import Priority

MANDATORY_PROTECTED_NAMESPACES: frozenset[str] = frozenset(
    {"kube-system", "falco", "kestrel", "monitoring"}
)

_DNS1123_LABEL = re.compile(r"^[a-z0-9]([-a-z0-9]*[a-z0-9])?$")
_DURATION = re.compile(r"^(?P<n>\d+)(?P<unit>ms|s|m|h)$")
_SIZE = re.compile(r"^(?P<n>\d+)(?P<unit>Ki|Mi|Gi|K|M|G|B?)$")

_DURATION_UNIT_SECONDS = {"ms": 0.001, "s": 1.0, "m": 60.0, "h": 3600.0}
_SIZE_UNIT_BYTES = {
    "": 1,
    "B": 1,
    "K": 1000,
    "M": 1000**2,
    "G": 1000**3,
    "Ki": 1024,
    "Mi": 1024**2,
    "Gi": 1024**3,
}


def parse_duration(value: object) -> float:
    """Parse '60s'/'1m'/'1h' (or an int number of seconds) into seconds, bounded 1s..1h."""
    if isinstance(value, bool):
        raise ValueError(f"invalid duration: {value!r}")
    if isinstance(value, int | float):
        seconds = float(value)
    elif isinstance(value, str):
        m = _DURATION.match(value.strip())
        if m is None:
            raise ValueError(f"invalid duration: {value!r} (use <int>ms|s|m|h)")
        seconds = int(m["n"]) * _DURATION_UNIT_SECONDS[m["unit"]]
    else:
        raise ValueError(f"invalid duration: {value!r}")
    if not 1.0 <= seconds <= 3600.0:
        raise ValueError(f"duration out of range (1s..1h): {value!r}")
    return seconds


def parse_size(value: object) -> int:
    """Parse '5Mi'/'500K' (or an int number of bytes) into bytes, must be positive."""
    if isinstance(value, bool):
        raise ValueError(f"invalid size: {value!r}")
    if isinstance(value, int):
        size = value
    elif isinstance(value, str):
        m = _SIZE.match(value.strip())
        if m is None:
            raise ValueError(f"invalid size: {value!r} (use <int>Ki|Mi|Gi|K|M|G)")
        size = int(m["n"]) * _SIZE_UNIT_BYTES[m["unit"]]
    else:
        raise ValueError(f"invalid size: {value!r}")
    if size <= 0:
        raise ValueError(f"size must be positive: {value!r}")
    return size


Duration = Annotated[float, BeforeValidator(parse_duration)]
ByteSize = Annotated[int, BeforeValidator(parse_size)]


class Action(StrEnum):
    NOTIFY = "notify"
    LABEL = "label"
    ISOLATE = "isolate"
    COLLECT_EVIDENCE = "collect_evidence"
    TERMINATE = "terminate"


class _Strict(BaseModel):
    model_config = ConfigDict(
        alias_generator=to_camel, populate_by_name=True, extra="forbid", frozen=True
    )


class RateLimit(_Strict):
    capacity: int = Field(default=10, ge=1)
    refill_per_minute: int = Field(default=10, ge=1)


class IsolateDefaults(_Strict):
    detach: bool = True
    on_partial: Literal["continue", "terminate"] = "continue"


class EvidenceDefaults(_Strict):
    max_log_bytes: ByteSize = parse_size("5Mi")
    max_total_bytes: ByteSize = parse_size("50Mi")
    timeout: Duration = 30.0


class Defaults(_Strict):
    dry_run: bool = True
    dedup_window: Duration = 60.0
    protected_namespaces: list[str] = []
    rate_limit: RateLimit = RateLimit()
    isolate: IsolateDefaults = IsolateDefaults()
    evidence: EvidenceDefaults = EvidenceDefaults()

    @field_validator("protected_namespaces")
    @classmethod
    def _valid_namespace_names(cls, value: list[str]) -> list[str]:
        for ns in value:  # V6
            if not _DNS1123_LABEL.match(ns):
                raise ValueError(f"invalid namespace name in protectedNamespaces: {ns!r}")
        return value


class MatchCriteria(_Strict):
    rules: list[str] = []
    tags: list[str] = []
    min_priority: Priority | None = None

    @field_validator("min_priority", mode="before")
    @classmethod
    def _parse_priority(cls, value: object) -> object:
        return Priority.parse(value) if value is not None else None

    @field_validator("rules")
    @classmethod
    def _non_empty_rule_names(cls, value: list[str]) -> list[str]:
        if any(not r.strip() for r in value):  # V7
            raise ValueError("match.rules entries must be non-empty")
        return value

    @model_validator(mode="after")
    def _at_least_one_criterion(self) -> MatchCriteria:
        if not self.rules and not self.tags and self.min_priority is None:  # V3
            raise ValueError("match needs at least one of: rules, tags, minPriority")
        return self


class PolicyRule(_Strict):
    name: str
    description: str | None = None
    match: MatchCriteria
    actions: list[Action] = Field(min_length=1)
    dry_run: bool = False

    @field_validator("name")
    @classmethod
    def _valid_name(cls, value: str) -> str:
        if not _DNS1123_LABEL.match(value):
            raise ValueError(f"rule name must be a DNS-1123 label: {value!r}")
        return value

    @model_validator(mode="after")
    def _check_actions(self) -> PolicyRule:
        if len(set(self.actions)) != len(self.actions):  # V5
            raise ValueError(f"rule {self.name!r} has duplicate actions")
        if Action.TERMINATE in self.actions:  # V4
            t = self.actions.index(Action.TERMINATE)
            if Action.COLLECT_EVIDENCE not in self.actions[:t]:
                raise ValueError(
                    f"rule {self.name!r}: terminate must be preceded by collect_evidence"
                )
        return self


class ResponsePolicy(_Strict):
    api_version: Literal["kestrel.io/v1alpha1"]  # V1
    kind: Literal["ResponsePolicy"]  # V1
    defaults: Defaults = Defaults()
    rules: list[PolicyRule] = []

    @model_validator(mode="after")
    def _unique_rule_names(self) -> ResponsePolicy:
        names = [r.name for r in self.rules]
        if len(set(names)) != len(names):  # V2
            dupes = sorted({n for n in names if names.count(n) > 1})
            raise ValueError(f"duplicate rule names: {', '.join(dupes)}")
        return self

    @property
    def effective_protected_namespaces(self) -> frozenset[str]:
        return MANDATORY_PROTECTED_NAMESPACES | set(self.defaults.protected_namespaces)

    def effective_dry_run(self, rule: PolicyRule, force: bool = False) -> bool:
        """Dry-run is on if any layer turns it on; no layer can turn it off."""
        return force or self.defaults.dry_run or rule.dry_run
