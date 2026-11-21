"""Policy matching: find the first rule whose criteria all match an event."""

from __future__ import annotations

from kestrel.models.falco import FalcoEvent
from kestrel.models.policy import MatchCriteria, PolicyRule, ResponsePolicy


def _matches(criteria: MatchCriteria, event: FalcoEvent) -> bool:
    # Criteria are combined with AND; an empty criterion is not a constraint.
    rule_ok = not criteria.rules or event.rule in criteria.rules
    tags_ok = not criteria.tags or bool(set(criteria.tags) & set(event.tags))
    priority_ok = criteria.min_priority is None or event.priority >= criteria.min_priority
    return rule_ok and tags_ok and priority_ok


def match_rule(policy: ResponsePolicy, event: FalcoEvent) -> PolicyRule | None:
    """Return the first policy rule that matches the event, or None (first-match-wins)."""
    for rule in policy.rules:
        if _matches(rule.match, event):
            return rule
    return None
