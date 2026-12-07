"""Tests for YAML detection rules and stateful sliding-window correlation."""

from pathlib import Path

from soc_auto.demo import generate_demo_logs
from soc_auto.detection import CorrelationEngine, load_rules
from soc_auto.parsers import LogParserRegistry


def test_rules_load_and_correlate_multi_stage_attack():
    rules = load_rules(Path("rules"))
    assert len(rules) >= 9

    reg = LogParserRegistry()
    events = reg.parse_text(generate_demo_logs())
    engine = CorrelationEngine(rules)
    alerts = engine.process_events(events)

    rule_ids = {a.rule_id for a in alerts}
    assert "SOC-AUTH-001" in rule_ids  # SSH Brute Force threshold
    assert "SOC-AUTH-002" in rule_ids  # SSH Compromise sequence after failures
    assert "SOC-PRIV-001" in rule_ids  # Sudo shell + useradd
    assert "SOC-WEB-001" in rule_ids   # Web SQLi
    assert "SOC-WEB-002" in rule_ids   # Web scanner burst
    assert "SOC-NET-001" in rule_ids   # Port scan distinct_count
    assert "SOC-NET-002" in rule_ids   # Outbound C2 port 4444
    assert "SOC-END-001" in rule_ids   # PowerShell encoded
    assert "SOC-CLD-001" in rule_ids   # CloudTrail AttachUserPolicy


def test_benign_events_do_not_trigger_alerts():
    rules = load_rules(Path("rules"))
    reg = LogParserRegistry()
    benign = "\n".join(
        [
            "2026-12-07T10:00:00+00:00 web1 sshd[123]: Accepted publickey for ops from 10.0.0.1 port 44120 ssh2",
            '10.0.0.1 - ops [07/Dec/2026:10:00:05 +0000] "GET /healthz HTTP/1.1" 200 15 "-" "kube-probe/1.29"',
        ]
    )
    alerts = CorrelationEngine(rules).process_events(reg.parse_text(benign))
    assert alerts == []
