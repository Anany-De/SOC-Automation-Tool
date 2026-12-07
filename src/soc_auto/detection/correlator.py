"""Stateless and stateful sliding-window alert correlation engine."""

from __future__ import annotations

from collections import defaultdict, deque
from datetime import timedelta
from typing import Any

from soc_auto.detection.rules import (
    DetectionRule,
    event_matches_clause,
    event_matches_rule,
    get_event_field,
)
from soc_auto.models import Alert, SecurityEvent, utc_iso
from soc_auto.parsers.ioc_extractor import merge_iocs


class CorrelationEngine:
    """Evaluates YAML detection and correlation rules over SecurityEvents."""

    def __init__(self, rules: list[DetectionRule]) -> None:
        self.rules = rules
        # State buffers keyed by (rule_id, group_key)
        self._windows: dict[tuple[str, str], deque[SecurityEvent]] = defaultdict(deque)
        self._sequence_state: dict[tuple[str, str], dict[str, Any]] = {}

    @staticmethod
    def _group_key(event: SecurityEvent, group_by: list[str]) -> str:
        if not group_by:
            return "global"
        parts = [str(get_event_field(event, field) or "-") for field in group_by]
        return "|".join(parts)

    @staticmethod
    def _fingerprint(rule: DetectionRule, event: SecurityEvent) -> str:
        return "|".join(
            [
                rule.rule_id,
                str(event.src_ip or "-"),
                str(event.user or "-"),
                str(event.hostname or "-"),
            ]
        )

    def _build_alert(self, rule: DetectionRule, events: list[SecurityEvent]) -> Alert:
        first_ev = events[0]
        last_ev = events[-1]
        iocs = merge_iocs(*(ev.iocs for ev in events))
        # Ensure src_ip / dst_ip are represented if public or relevant
        if first_ev.src_ip and first_ev.src_ip not in iocs.get("ips", []):
            iocs.setdefault("ips", [])
            if first_ev.src_ip not in iocs["ips"]:
                iocs["ips"].append(first_ev.src_ip)

        return Alert(
            rule_id=rule.rule_id,
            title=rule.title,
            description=rule.description,
            severity=rule.severity,
            risk_score=rule.severity.score,
            mitre_tactic=rule.mitre_tactic,
            mitre_technique=rule.mitre_technique,
            src_ip=last_ev.src_ip or first_ev.src_ip,
            dst_ip=last_ev.dst_ip or first_ev.dst_ip,
            user=last_ev.user or first_ev.user,
            hostname=last_ev.hostname or first_ev.hostname,
            event_count=len(events),
            fingerprint=self._fingerprint(rule, last_ev),
            first_seen=utc_iso(first_ev.timestamp),
            last_seen=utc_iso(last_ev.timestamp),
            iocs=iocs,
            sample_events=[ev.to_dict() for ev in events[-5:]],
            tags=list(dict.fromkeys(rule.tags)),
        )

    def _evict_expired(self, buf: deque[SecurityEvent], now_ts: Any, window_sec: int) -> None:
        cutoff = now_ts - timedelta(seconds=window_sec)
        while buf and buf[0].timestamp < cutoff:
            buf.popleft()

    def process_events(self, events: list[SecurityEvent]) -> list[Alert]:
        """Process a batch of events in chronological order and return deduplicated alerts."""
        ordered = sorted(events, key=lambda e: e.timestamp)
        deduped: dict[str, Alert] = {}

        for event in ordered:
            for rule in self.rules:
                alert = self._evaluate_rule(rule, event)
                if alert is None:
                    continue
                fp = alert.fingerprint
                if fp in deduped:
                    existing = deduped[fp]
                    existing.event_count += alert.event_count
                    existing.last_seen = alert.last_seen
                    existing.iocs = merge_iocs(existing.iocs, alert.iocs)
                    existing.sample_events = (existing.sample_events + alert.sample_events)[-5:]
                else:
                    deduped[fp] = alert

        return list(deduped.values())

    def _evaluate_rule(self, rule: DetectionRule, event: SecurityEvent) -> Alert | None:
        corr = rule.correlation
        if not corr:
            if event_matches_rule(event, rule):
                return self._build_alert(rule, [event])
            return None

        corr_type = str(corr.get("type", "threshold")).lower()
        group_by = list(corr.get("group_by") or ["src_ip"])
        window_sec = int(corr.get("window_seconds", 120))
        g_key = self._group_key(event, group_by)
        if g_key.replace("|", "").replace("-", "") == "":
            return None
        state_key = (rule.rule_id, g_key)

        if corr_type == "sequence":
            return self._eval_sequence(rule, corr, state_key, event, window_sec)

        if not event_matches_rule(event, rule):
            return None

        buf = self._windows[state_key]
        buf.append(event)
        self._evict_expired(buf, event.timestamp, window_sec)

        if corr_type == "threshold":
            threshold = int(corr.get("threshold", 5))
            if len(buf) >= threshold:
                matched = list(buf)
                buf.clear()
                return self._build_alert(rule, matched)
            return None

        if corr_type == "distinct_count":
            distinct_field = str(corr.get("distinct_field", "dst_port"))
            threshold = int(corr.get("threshold", 8))
            distinct_vals = {
                get_event_field(ev, distinct_field)
                for ev in buf
                if get_event_field(ev, distinct_field) is not None
            }
            if len(distinct_vals) >= threshold:
                matched = list(buf)
                buf.clear()
                alert = self._build_alert(rule, matched)
                alert.description = (
                    f"{alert.description} (distinct {distinct_field}={len(distinct_vals)})"
                ).strip()
                return alert
            return None

        raise ValueError(f"Unsupported correlation type: {corr_type}")

    def _eval_sequence(
        self,
        rule: DetectionRule,
        corr: dict[str, Any],
        state_key: tuple[str, str],
        event: SecurityEvent,
        window_sec: int,
    ) -> Alert | None:
        steps = corr.get("steps") or []
        if len(steps) < 2:
            return None

        step1_clause = steps[0].get("match") or {}
        step1_min = int(steps[0].get("min_count", 1))
        step2_clause = steps[1].get("match") or {}

        state = self._sequence_state.setdefault(state_key, {"events": deque()})
        buf: deque[SecurityEvent] = state["events"]
        self._evict_expired(buf, event.timestamp, window_sec)

        if event_matches_clause(event, step1_clause):
            buf.append(event)
            return None

        if event_matches_clause(event, step2_clause) and len(buf) >= step1_min:
            matched = list(buf) + [event]
            buf.clear()
            return self._build_alert(rule, matched)

        return None
