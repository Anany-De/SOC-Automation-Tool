"""YAML Sigma-style detection rule loader, validator, and condition evaluator."""

from __future__ import annotations

import ipaddress
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

import yaml

from soc_auto.models import SecurityEvent, Severity


@dataclass(slots=True)
class DetectionRule:
    """Represents a YAML detection or correlation rule."""

    rule_id: str
    title: str
    description: str = ""
    severity: Severity = Severity.MEDIUM
    enabled: bool = True
    mitre_tactic: str = ""
    mitre_technique: str = ""
    tags: list[str] = field(default_factory=list)
    match: dict[str, Any] = field(default_factory=dict)
    any_of: list[dict[str, Any]] = field(default_factory=list)
    exclude: dict[str, Any] = field(default_factory=dict)
    correlation: dict[str, Any] | None = None
    source_file: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any], source_file: str = "") -> DetectionRule:
        for req in ("id", "title"):
            if not data.get(req):
                raise ValueError(f"Rule missing required field '{req}' in {source_file or '<dict>'}")

        detection = data.get("detection") or {}
        if not isinstance(detection, dict):
            raise ValueError(f"Rule '{data['id']}' detection block must be a mapping")

        mitre = data.get("mitre") or {}
        correlation = data.get("correlation")
        if correlation is not None and not isinstance(correlation, dict):
            raise ValueError(f"Rule '{data['id']}' correlation block must be a mapping")

        return cls(
            rule_id=str(data["id"]),
            title=str(data["title"]),
            description=str(data.get("description", "")),
            severity=Severity.from_str(data.get("severity", "medium")),
            enabled=bool(data.get("enabled", True)),
            mitre_tactic=str(mitre.get("tactic", data.get("mitre_tactic", ""))),
            mitre_technique=str(mitre.get("technique", data.get("mitre_technique", ""))),
            tags=[str(t) for t in data.get("tags", [])],
            match=dict(detection.get("match") or {}),
            any_of=list(detection.get("any_of") or []),
            exclude=dict(detection.get("exclude") or {}),
            correlation=dict(correlation) if correlation else None,
            source_file=source_file,
        )


def load_rules(rules_dir: Path) -> list[DetectionRule]:
    """Load and validate all YAML rules from a directory."""
    if not rules_dir.exists():
        return []
    rules: list[DetectionRule] = []
    for path in sorted(rules_dir.glob("*.y*ml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not raw:
            continue
        items = raw if isinstance(raw, list) else [raw]
        for item in items:
            rule = DetectionRule.from_dict(item, source_file=str(path))
            if rule.enabled:
                rules.append(rule)
    return rules


def get_event_field(event: SecurityEvent, field_path: str) -> Any:
    """Resolve a dotted field path on a SecurityEvent (including extra and iocs)."""
    if field_path.startswith("extra."):
        cur: Any = event.extra
        for part in field_path.split(".")[1:]:
            if isinstance(cur, dict):
                cur = cur.get(part)
            else:
                return None
        return cur
    if field_path == "severity":
        return event.severity.value
    return getattr(event, field_path, event.extra.get(field_path))


def _match_condition(actual: Any, operator: str, expected: Any) -> bool:
    if actual is None:
        return False

    if operator == "eq":
        if isinstance(actual, str) and isinstance(expected, str):
            return actual.lower() == expected.lower()
        return actual == expected

    if operator == "contains":
        if isinstance(actual, (list, tuple, set)):
            exp_low = str(expected).lower()
            return any(exp_low in str(item).lower() for item in actual)
        if isinstance(expected, list):
            act_low = str(actual).lower()
            return any(str(tok).lower() in act_low for tok in expected)
        return str(expected).lower() in str(actual).lower()

    if operator == "regex":
        if isinstance(actual, (list, tuple)):
            return any(re.search(str(expected), str(item), re.IGNORECASE) for item in actual)
        return bool(re.search(str(expected), str(actual), re.IGNORECASE))

    if operator == "in":
        if not isinstance(expected, (list, tuple, set)):
            expected = [expected]
        norm_expected = {str(v).lower() for v in expected}
        if isinstance(actual, (list, tuple, set)):
            return any(str(item).lower() in norm_expected for item in actual)
        return str(actual).lower() in norm_expected

    if operator == "startswith":
        return str(actual).lower().startswith(str(expected).lower())

    if operator == "endswith":
        return str(actual).lower().endswith(str(expected).lower())

    if operator == "cidr":
        try:
            ip_obj = ipaddress.ip_address(str(actual))
            nets = expected if isinstance(expected, list) else [expected]
            return any(ip_obj in ipaddress.ip_network(str(net), strict=False) for net in nets)
        except ValueError:
            return False

    if operator in {"gt", "gte", "lt", "lte"}:
        try:
            a_num = float(actual)
            e_num = float(expected)
        except (TypeError, ValueError):
            return False
        if operator == "gt":
            return a_num > e_num
        if operator == "gte":
            return a_num >= e_num
        if operator == "lt":
            return a_num < e_num
        return a_num <= e_num

    raise ValueError(f"Unsupported rule operator: {operator}")


def event_matches_clause(event: SecurityEvent, clause: dict[str, Any]) -> bool:
    """Return True if all key/operator conditions in `clause` match `event`."""
    if not clause:
        return True
    for key, expected in clause.items():
        if "__" in key:
            field_name, op = key.rsplit("__", 1)
        else:
            field_name, op = key, "eq"
        actual = get_event_field(event, field_name)
        if not _match_condition(actual, op, expected):
            return False
    return True


def event_matches_rule(event: SecurityEvent, rule: DetectionRule) -> bool:
    """Evaluate a rule's match, any_of, and exclude clauses against an event."""
    if rule.exclude and event_matches_clause(event, rule.exclude):
        return False
    if rule.match and not event_matches_clause(event, rule.match):
        return False
    if rule.any_of:
        return any(event_matches_clause(event, sub) for sub in rule.any_of)
    return bool(rule.match)
