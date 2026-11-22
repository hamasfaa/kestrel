import pytest

from kestrel.selectors import LabelSelector, SelectorRequirement, selector_matches


def sel(
    match_labels: dict[str, str] | None = None,
    *reqs: SelectorRequirement,
) -> LabelSelector:
    return LabelSelector(match_labels=match_labels or {}, match_expressions=reqs)


def test_empty_selector_matches_everything() -> None:
    assert LabelSelector().is_empty
    assert selector_matches(LabelSelector(), {}) is True
    assert selector_matches(LabelSelector(), {"app": "web"}) is True


def test_match_labels_all_must_match() -> None:
    s = sel({"app": "web", "tier": "fe"})
    assert selector_matches(s, {"app": "web", "tier": "fe", "x": "y"}) is True
    assert selector_matches(s, {"app": "web"}) is False
    assert selector_matches(s, {"app": "web", "tier": "be"}) is False


def test_in_operator() -> None:
    s = sel(None, SelectorRequirement("env", "In", ("prod", "stg")))
    assert selector_matches(s, {"env": "prod"}) is True
    assert selector_matches(s, {"env": "dev"}) is False
    assert selector_matches(s, {}) is False  # absent key is not In


def test_not_in_operator() -> None:
    s = sel(None, SelectorRequirement("env", "NotIn", ("prod",)))
    assert selector_matches(s, {"env": "dev"}) is True
    assert selector_matches(s, {}) is True  # absent key satisfies NotIn
    assert selector_matches(s, {"env": "prod"}) is False


def test_exists_and_does_not_exist() -> None:
    exists = sel(None, SelectorRequirement("app", "Exists"))
    assert selector_matches(exists, {"app": "web"}) is True
    assert selector_matches(exists, {}) is False

    absent = sel(None, SelectorRequirement("app", "DoesNotExist"))
    assert selector_matches(absent, {}) is True
    assert selector_matches(absent, {"app": "web"}) is False


def test_match_labels_and_expressions_are_anded() -> None:
    s = sel({"app": "web"}, SelectorRequirement("env", "In", ("prod",)))
    assert selector_matches(s, {"app": "web", "env": "prod"}) is True
    assert selector_matches(s, {"app": "web", "env": "dev"}) is False


def test_unknown_operator_raises() -> None:
    s = sel(None, SelectorRequirement("app", "Bogus"))
    with pytest.raises(ValueError, match="unknown selector operator"):
        selector_matches(s, {"app": "web"})
