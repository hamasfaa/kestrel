import pytest

from kestrel.config import Settings
from kestrel.pipeline.safety import IgnoreReason, namespace_verdict

PROTECTED = frozenset({"kube-system", "falco", "kestrel", "monitoring"})
TARGETS = frozenset({"vuln-app", "team-a"})


def test_targeted_namespace_passes() -> None:
    assert namespace_verdict("vuln-app", PROTECTED, TARGETS) is None


def test_protected_namespace_is_rejected() -> None:
    assert namespace_verdict("kube-system", PROTECTED, TARGETS) is IgnoreReason.PROTECTED_NAMESPACE


def test_untargeted_namespace_is_rejected() -> None:
    assert namespace_verdict("default", PROTECTED, TARGETS) is IgnoreReason.NAMESPACE_NOT_TARGETED


def test_protected_wins_over_untargeted() -> None:
    # A protected namespace that is also not targeted reports as protected (checked first).
    assert namespace_verdict("falco", PROTECTED, frozenset()) is IgnoreReason.PROTECTED_NAMESPACE


def test_settings_parse_comma_separated_target_namespaces() -> None:
    settings = Settings(webhook_token="t", target_namespaces="vuln-app, team-a ,")
    assert settings.target_namespaces == frozenset({"vuln-app", "team-a"})


def test_settings_accept_list_target_namespaces() -> None:
    settings = Settings(webhook_token="t", target_namespaces=["vuln-app", "team-a"])
    assert settings.target_namespaces == frozenset({"vuln-app", "team-a"})


def test_settings_default_target_namespaces_empty() -> None:
    assert Settings(webhook_token="t").target_namespaces == frozenset()


@pytest.mark.parametrize("ns", ["vuln-app", "team-a"])
def test_parsed_namespaces_are_usable_targets(ns: str) -> None:
    settings = Settings(webhook_token="t", target_namespaces="vuln-app,team-a")
    assert namespace_verdict(ns, PROTECTED, settings.target_namespaces) is None
