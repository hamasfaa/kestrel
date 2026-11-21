import json
from pathlib import Path
from typing import Any

import pytest

from kestrel.models.falco import FalcoEvent, Priority
from kestrel.models.policy import (
    MANDATORY_PROTECTED_NAMESPACES,
    Action,
    ResponsePolicy,
    parse_duration,
    parse_size,
)
from kestrel.policy.engine import match_rule
from kestrel.policy.loader import PolicyError, load_policy

FIXTURES = Path(__file__).parents[1] / "fixtures" / "falco"
REFERENCE_POLICY = Path(__file__).parents[3] / "deploy" / "kestrel" / "policy.yaml"

MINIMAL: dict[str, Any] = {
    "apiVersion": "kestrel.io/v1alpha1",
    "kind": "ResponsePolicy",
    "rules": [{"name": "r1", "match": {"rules": ["A"]}, "actions": ["label", "notify"]}],
}


def policy(**overrides: Any) -> ResponsePolicy:
    data = {**MINIMAL, **overrides}
    return ResponsePolicy.model_validate(data)


def event(rule: str = "A", tags: list[str] | None = None, priority: str = "Warning") -> FalcoEvent:
    return FalcoEvent.model_validate(
        {
            "output": "x",
            "priority": priority,
            "rule": rule,
            "time": "2026-11-21T08:26:20.5Z",
            "source": "syscall",
            "tags": tags or [],
            "output_fields": {"k8s.ns.name": "vuln-app", "k8s.pod.name": "p"},
        }
    )


# --- duration / size parsing (V8) ------------------------------------------


@pytest.mark.parametrize(
    ("text", "seconds"),
    [("60s", 60.0), ("1000ms", 1.0), ("1m", 60.0), ("1h", 3600.0), (30, 30.0)],
)
def test_parse_duration(text: object, seconds: float) -> None:
    assert parse_duration(text) == seconds


@pytest.mark.parametrize("bad", ["0s", "500ms", "2h", "", "10x", True, "-5s", None, ["x"]])
def test_parse_duration_rejects(bad: object) -> None:
    with pytest.raises(ValueError, match="duration"):
        parse_duration(bad)


@pytest.mark.parametrize(
    ("text", "size"),
    [("5Mi", 5 * 1024**2), ("50Mi", 50 * 1024**2), ("500K", 500_000), (1024, 1024)],
)
def test_parse_size(text: object, size: int) -> None:
    assert parse_size(text) == size


@pytest.mark.parametrize("bad", ["0", "-1", "5Zi", True, "abc", None, ["x"]])
def test_parse_size_rejects(bad: object) -> None:
    with pytest.raises(ValueError, match="size"):
        parse_size(bad)


# --- validation rules V1..V7 ------------------------------------------------


@pytest.mark.parametrize("field", ["apiVersion", "kind"])
def test_v1_api_version_and_kind_exact(field: str) -> None:
    data = {**MINIMAL, field: "wrong"}
    with pytest.raises(Exception, match=field):
        ResponsePolicy.model_validate(data)


def test_v2_rule_names_unique() -> None:
    rules = [
        {"name": "dup", "match": {"rules": ["A"]}, "actions": ["label"]},
        {"name": "dup", "match": {"rules": ["B"]}, "actions": ["label"]},
    ]
    with pytest.raises(ValueError, match="duplicate rule names"):
        policy(rules=rules)


def test_v3_match_needs_a_criterion() -> None:
    with pytest.raises(ValueError, match="at least one"):
        policy(rules=[{"name": "r", "match": {}, "actions": ["label"]}])


def test_v4_terminate_requires_evidence_before_it() -> None:
    with pytest.raises(ValueError, match="collect_evidence"):
        policy(rules=[{"name": "r", "match": {"rules": ["A"]}, "actions": ["label", "terminate"]}])


def test_v4_terminate_after_evidence_is_allowed() -> None:
    p = policy(
        rules=[
            {
                "name": "r",
                "match": {"rules": ["A"]},
                "actions": ["collect_evidence", "terminate"],
            }
        ]
    )
    assert Action.TERMINATE in p.rules[0].actions


def test_v5_no_duplicate_actions() -> None:
    with pytest.raises(ValueError, match="duplicate actions"):
        policy(rules=[{"name": "r", "match": {"rules": ["A"]}, "actions": ["label", "label"]}])


def test_v6_protected_namespace_names_validated() -> None:
    with pytest.raises(ValueError, match="protectedNamespaces"):
        policy(defaults={"protectedNamespaces": ["Bad_Name"]})


def test_v7_empty_rule_name_rejected() -> None:
    with pytest.raises(ValueError, match="non-empty"):
        policy(rules=[{"name": "r", "match": {"rules": [" "]}, "actions": ["label"]}])


def test_unknown_key_is_rejected() -> None:
    with pytest.raises(ValueError, match=r"dryrun|extra|forbidden|Extra"):
        policy(defaults={"dryrun": True})


def test_invalid_rule_name_rejected() -> None:
    with pytest.raises(ValueError, match="DNS-1123"):
        policy(rules=[{"name": "Bad Name", "match": {"rules": ["A"]}, "actions": ["label"]}])


def test_empty_actions_rejected() -> None:
    with pytest.raises(ValueError, match=r"actions|at least|short"):
        policy(rules=[{"name": "r", "match": {"rules": ["A"]}, "actions": []}])


# --- protected namespaces and dry-run --------------------------------------


def test_mandatory_protected_namespaces_always_present() -> None:
    p = policy(defaults={"protectedNamespaces": ["extra"]})
    assert p.effective_protected_namespaces >= MANDATORY_PROTECTED_NAMESPACES
    assert "extra" in p.effective_protected_namespaces


def test_mandatory_protected_namespaces_cannot_be_dropped() -> None:
    p = policy(defaults={"protectedNamespaces": []})
    assert p.effective_protected_namespaces >= MANDATORY_PROTECTED_NAMESPACES


def test_effective_dry_run_cannot_be_turned_off_by_one_layer() -> None:
    p = policy(defaults={"dryRun": True})
    assert p.effective_dry_run(p.rules[0]) is True
    p2 = policy(defaults={"dryRun": False})
    assert p2.effective_dry_run(p2.rules[0]) is False
    assert p2.effective_dry_run(p2.rules[0], force=True) is True


def test_rule_dry_run_forces_on() -> None:
    p = policy(
        defaults={"dryRun": False},
        rules=[{"name": "r", "match": {"rules": ["A"]}, "actions": ["label"], "dryRun": True}],
    )
    assert p.effective_dry_run(p.rules[0]) is True


# --- matching semantics -----------------------------------------------------


def test_match_by_rule_name() -> None:
    p = policy()
    assert match_rule(p, event("A")) is p.rules[0]
    assert match_rule(p, event("Z")) is None


def test_first_match_wins() -> None:
    p = policy(
        rules=[
            {"name": "first", "match": {"tags": ["t"]}, "actions": ["label"]},
            {"name": "second", "match": {"rules": ["A"]}, "actions": ["notify"]},
        ]
    )
    matched = match_rule(p, event("A", tags=["t"]))
    assert matched is not None
    assert matched.name == "first"


def test_match_and_semantics() -> None:
    p = policy(
        rules=[{"name": "r", "match": {"rules": ["A"], "tags": ["t"]}, "actions": ["label"]}]
    )
    assert match_rule(p, event("A", tags=["t"])) is not None
    assert match_rule(p, event("A", tags=["other"])) is None


def test_match_tags_any_of() -> None:
    p = policy(rules=[{"name": "r", "match": {"tags": ["x", "y"]}, "actions": ["label"]}])
    assert match_rule(p, event(tags=["y"])) is not None
    assert match_rule(p, event(tags=["z"])) is None


def test_match_min_priority_boundary() -> None:
    p = policy(rules=[{"name": "r", "match": {"minPriority": "Warning"}, "actions": ["label"]}])
    assert match_rule(p, event(priority="Warning")) is not None
    assert match_rule(p, event(priority="Critical")) is not None
    assert match_rule(p, event(priority="Notice")) is None


def test_min_priority_parsed_from_string() -> None:
    p = policy(rules=[{"name": "r", "match": {"minPriority": "error"}, "actions": ["label"]}])
    assert p.rules[0].match.min_priority is Priority.ERROR


# --- loader -----------------------------------------------------------------


def test_reference_policy_loads_and_covers_all_scenarios() -> None:
    p = load_policy(REFERENCE_POLICY)
    names = {r.name for r in p.rules}
    assert {"shell-in-container", "reverse-shell", "container-drift", "crypto-mining"} <= names


def test_reference_policy_matches_every_fixture() -> None:
    p = load_policy(REFERENCE_POLICY)
    for fixture in FIXTURES.glob("*.json"):
        data = json.loads(fixture.read_text())
        assert match_rule(p, FalcoEvent.model_validate(data)) is not None, fixture.name


def test_loader_missing_file() -> None:
    with pytest.raises(PolicyError, match="cannot read"):
        load_policy("does-not-exist.yaml")


def test_loader_bad_yaml(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text("key: [unclosed")
    with pytest.raises(PolicyError, match="not valid YAML"):
        load_policy(f)


def test_loader_not_a_mapping(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text("- a\n- b\n")
    with pytest.raises(PolicyError, match="must be a mapping"):
        load_policy(f)


def test_loader_invalid_policy(tmp_path: Path) -> None:
    f = tmp_path / "p.yaml"
    f.write_text("apiVersion: wrong\nkind: ResponsePolicy\n")
    with pytest.raises(PolicyError, match="invalid"):
        load_policy(f)


def test_loader_unknown_rule_warns(tmp_path: Path, caplog: pytest.LogCaptureFixture) -> None:
    f = tmp_path / "p.yaml"
    f.write_text(
        "apiVersion: kestrel.io/v1alpha1\nkind: ResponsePolicy\n"
        "rules:\n  - name: r\n    match: { rules: ['Unknown Rule'] }\n    actions: [label]\n"
    )
    with caplog.at_level("WARNING"):
        load_policy(f, known_rules={"Known Rule"})
    assert "Unknown Rule" in caplog.text
