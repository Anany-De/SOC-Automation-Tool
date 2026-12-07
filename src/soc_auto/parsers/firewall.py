"""Firewall / network flow log parser (UFW, iptables, pfSense key-value)."""

from __future__ import annotations

import re

from soc_auto.models import SecurityEvent, Severity, parse_timestamp
from soc_auto.parsers.ioc_extractor import extract_iocs

_SYSLOG_TS_HOST_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+(?P<host>\S+)\s+(?P<rest>.+)$"
)
_KV_RE = re.compile(r"\b(SRC|DST|PROTO|SPT|DPT|IN|OUT|ACTION)=([^\s]+)")


class FirewallParser:
    """Parses UFW, iptables, and key-value firewall logs."""

    name = "firewall"

    def can_parse(self, line: str) -> bool:
        return "[UFW " in line or ("SRC=" in line and "DST=" in line and "PROTO=" in line)

    def parse(self, line: str) -> SecurityEvent | None:
        if not self.can_parse(line):
            return None

        ts = parse_timestamp(None)
        host = None
        rest = line
        if prefix := _SYSLOG_TS_HOST_RE.match(line):
            ts = parse_timestamp(prefix.group("ts"))
            host = prefix.group("host")
            rest = prefix.group("rest")

        kv = {k: v for k, v in _KV_RE.findall(rest)}
        action_raw = "ALLOW"
        if "[UFW BLOCK]" in rest or "DROP" in rest or "DENY" in rest or kv.get("ACTION", "").upper() in {"BLOCK", "DROP", "DENY"}:
            action_raw = "BLOCK"
        elif "[UFW AUDIT]" in rest:
            action_raw = "AUDIT"

        src_ip = kv.get("SRC")
        dst_ip = kv.get("DST")
        proto = kv.get("PROTO", "").lower() or None
        spt = int(kv["SPT"]) if kv.get("SPT", "").isdigit() else None
        dpt = int(kv["DPT"]) if kv.get("DPT", "").isdigit() else None

        outcome = "blocked" if action_raw == "BLOCK" else "allowed"
        severity = Severity.LOW if action_raw == "BLOCK" else Severity.INFO
        tags = ["firewall", f"fw_{outcome}"]
        if dpt in {4444, 1337, 31337, 6667, 9001, 5555}:
            tags.append("suspicious_port")
            severity = Severity.HIGH

        return SecurityEvent(
            timestamp=ts,
            source_type=self.name,
            event_category="network",
            action=f"firewall_{outcome}",
            outcome=outcome,
            severity=severity,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=spt,
            dst_port=dpt,
            protocol=proto,
            hostname=host,
            process="kernel",
            message=f"{action_raw} {proto or 'ip'} {src_ip}:{spt or '*'} -> {dst_ip}:{dpt or '*'}",
            raw_log=line,
            iocs=extract_iocs(line),
            tags=tags,
            extra={k.lower(): v for k, v in kv.items()},
        )
