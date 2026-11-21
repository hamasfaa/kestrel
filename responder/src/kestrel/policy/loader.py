"""Load and validate the response policy from a YAML file."""

from __future__ import annotations

import logging
from pathlib import Path
from typing import Any

import yaml
from pydantic import ValidationError

from kestrel.models.policy import ResponsePolicy

logger = logging.getLogger(__name__)


class PolicyError(Exception):
    """Raised when the policy file is missing, unparseable, or invalid."""


def load_policy(path: str | Path, known_rules: set[str] | None = None) -> ResponsePolicy:
    """Load, parse and validate the policy. Raises PolicyError on any problem.

    If `known_rules` is given, rule names in `match.rules` that are not in it are logged as warnings
    (V7); unknown names are not an error, so the responder is not coupled to a Falco rule dump.
    """
    p = Path(path)
    try:
        raw_text = p.read_text(encoding="utf-8")
    except OSError as exc:
        raise PolicyError(f"cannot read policy file {p}: {exc}") from exc

    try:
        data: Any = yaml.safe_load(raw_text)
    except yaml.YAMLError as exc:
        raise PolicyError(f"policy file {p} is not valid YAML: {exc}") from exc

    if not isinstance(data, dict):
        raise PolicyError(f"policy file {p} must be a mapping, got {type(data).__name__}")

    try:
        policy = ResponsePolicy.model_validate(data)
    except ValidationError as exc:
        raise PolicyError(f"policy file {p} is invalid:\n{exc}") from exc

    if known_rules is not None:
        referenced = {name for rule in policy.rules for name in rule.match.rules}
        for name in sorted(referenced - known_rules):
            logger.warning("policy references rule not in the known Falco rules: %r", name)

    return policy
