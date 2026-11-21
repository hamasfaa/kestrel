import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import pytest
from pydantic import ValidationError

from kestrel.models.falco import FalcoEvent, Priority, parse_rfc3339_nanos

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"


def load(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((FIXTURES / name).read_text())
    return data


# --- Priority ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("Critical", Priority.CRITICAL),
        ("warning", Priority.WARNING),
        ("NOTICE", Priority.NOTICE),
        ("Informational", Priority.INFORMATIONAL),
        ("Emergency", Priority.EMERGENCY),
    ],
)
def test_priority_parses_case_insensitively(text: str, expected: Priority) -> None:
    assert Priority.parse(text) == expected


def test_priority_ordering_supports_min_priority() -> None:
    assert Priority.CRITICAL >= Priority.WARNING
    assert not (Priority.NOTICE >= Priority.ERROR)


def test_priority_parse_passthrough_and_int() -> None:
    assert Priority.parse(Priority.ERROR) is Priority.ERROR
    assert Priority.parse(5) == Priority.CRITICAL


def test_priority_rejects_unknown() -> None:
    with pytest.raises(ValueError, match="unknown Falco priority"):
        Priority.parse("Bogus")


def test_priority_bool_is_not_an_int() -> None:
    with pytest.raises(ValueError, match="unknown Falco priority"):
        Priority.parse(True)


# --- Nanosecond time --------------------------------------------------------


def test_parse_rfc3339_keeps_nanoseconds() -> None:
    dt, ns = parse_rfc3339_nanos("2026-11-21T08:26:20.799351586Z")
    assert ns == 1795249580799351586
    assert dt == datetime(2026, 11, 21, 8, 26, 20, 799351, tzinfo=UTC)


def test_parse_rfc3339_without_fraction() -> None:
    _, ns = parse_rfc3339_nanos("2026-11-21T08:26:20Z")
    assert ns % 1_000_000_000 == 0


def test_parse_rfc3339_with_offset() -> None:
    _, ns = parse_rfc3339_nanos("2026-11-21T15:26:20.5+07:00")
    _, ns_utc = parse_rfc3339_nanos("2026-11-21T08:26:20.5Z")
    assert ns == ns_utc


def test_parse_rfc3339_rejects_garbage() -> None:
    with pytest.raises(ValueError, match="RFC 3339"):
        parse_rfc3339_nanos("not-a-time")


# --- FalcoEvent from fixtures ----------------------------------------------


@pytest.mark.parametrize(
    "name",
    [
        "01-terminal-shell.json",
        "02-sensitive-file.json",
        "03-reverse-shell.json",
        "04-drop-execute.json",
        "05-api-recon.json",
        "06-mining-pool.json",
    ],
)
def test_every_fixture_parses_with_pod_context(name: str) -> None:
    event = FalcoEvent.model_validate(load(name))
    assert event.has_pod_context
    assert event.namespace == "vuln-app"
    assert event.pod is not None
    assert event.container_id is not None
    assert event.time_ns > 0
    assert event.time.tzinfo is not None


def test_uuid_and_other_extra_fields_are_accepted() -> None:
    data = load("02-sensitive-file.json")
    data["uuid"] = "3f9a1c2e-0000-4000-8000-000000000000"
    event = FalcoEvent.model_validate(data)
    assert event.rule == "Read sensitive file untrusted"


def test_event_is_frozen() -> None:
    event = FalcoEvent.model_validate(load("02-sensitive-file.json"))
    with pytest.raises(ValidationError):
        event.rule = "changed"  # type: ignore[misc]


# --- Context validation (path-traversal defence) ---------------------------


def _event_with_fields(**fields: object) -> FalcoEvent:
    return FalcoEvent.model_validate(
        {
            "output": "x",
            "priority": "Warning",
            "rule": "r",
            "time": "2026-11-21T08:26:20.5Z",
            "source": "syscall",
            "output_fields": fields,
        }
    )


def test_missing_pod_context_is_reported() -> None:
    event = _event_with_fields()
    assert event.namespace is None
    assert event.pod is None
    assert not event.has_pod_context


@pytest.mark.parametrize("bad", ["../etc", "Foo", "a/b", "has space", "x" * 254])
def test_invalid_namespace_is_rejected(bad: str) -> None:
    event = _event_with_fields(**{"k8s.ns.name": bad, "k8s.pod.name": "pod"})
    assert event.namespace is None


def test_invalid_container_id_is_rejected() -> None:
    event = _event_with_fields(**{"container.id": "ZZZZ", "k8s.ns.name": "ns", "k8s.pod.name": "p"})
    assert event.container_id is None


def test_explicit_time_ns_is_preserved() -> None:
    event = FalcoEvent.model_validate(
        {
            "output": "x",
            "priority": "Notice",
            "rule": "r",
            "time": "2026-11-21T08:26:20.123456789Z",
            "time_ns": 42,
            "source": "syscall",
        }
    )
    assert event.time_ns == 42


def test_missing_required_field_raises() -> None:
    with pytest.raises(ValidationError):
        FalcoEvent.model_validate({"rule": "r", "priority": "Warning"})
