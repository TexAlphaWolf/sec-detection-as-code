"""Helpers: a rule from a detection, and its verdict on events by both evaluators."""

from __future__ import annotations

from typing import Any

from dac import reference as R
from dac.sigma import Rule, rule_from_dict

SYSMON = "Microsoft-Windows-Sysmon/Operational"


def make_rule(detection: dict[str, Any], logsource: dict[str, str] | None = None, **extra: Any) -> Rule:
    doc = {
        "title": "test rule",
        "id": "11111111-1111-4111-8111-111111111111",
        "status": "test",
        "logsource": logsource or {"product": "windows", "category": "process_creation"},
        "detection": detection,
        "level": "low",
        **extra,
    }
    return rule_from_dict(doc).compile()


def verdicts(detection: dict[str, Any], events: list[dict[str, Any]]) -> list[bool]:
    """What this evaluator says for each event, after checking pySigma says the same."""
    rule = make_rule(detection)
    own = [rule.matches(dict(e)) for e in events]
    rows = R.Table(events, R.fields_of(rule)).match(R.to_sql(rule))
    ref = [i in rows for i in range(len(events))]
    assert own == ref, (detection, own, ref)
    return own
