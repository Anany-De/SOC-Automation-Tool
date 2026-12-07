"""Detection rules and stateful correlation engine."""

from soc_auto.detection.correlator import CorrelationEngine
from soc_auto.detection.rules import DetectionRule, event_matches_clause, event_matches_rule, load_rules

__all__ = [
    "CorrelationEngine",
    "DetectionRule",
    "event_matches_clause",
    "event_matches_rule",
    "load_rules",
]
