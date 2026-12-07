"""Nginx / Apache Combined and Common HTTP access log parser."""

from __future__ import annotations

import re

from soc_auto.models import SecurityEvent, Severity, parse_timestamp
from soc_auto.parsers.ioc_extractor import extract_iocs

_COMBINED_RE = re.compile(
    r'^(?P<src_ip>\S+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<url>\S+)(?:\s+HTTP/\S+)?"\s+'
    r'(?P<status>\d{3})\s+(?P<bytes>\S+)'
    r'(?:\s+"(?P<referer>[^"]*)"\s+"(?P<ua>[^"]*)")?'
)


class WebAccessParser:
    """Parses Nginx and Apache HTTP access logs."""

    name = "web_access"

    def can_parse(self, line: str) -> bool:
        return bool(_COMBINED_RE.match(line))

    def parse(self, line: str) -> SecurityEvent | None:
        m = _COMBINED_RE.match(line)
        if not m:
            return None

        status = int(m.group("status"))
        method = m.group("method")
        url = m.group("url")
        ua = m.group("ua") or ""
        user = m.group("user")
        if user == "-":
            user = None

        severity = Severity.INFO
        outcome = "success" if status < 400 else "failure"
        if status >= 500:
            severity = Severity.MEDIUM
        elif status in {401, 403, 404}:
            severity = Severity.LOW

        tags = ["http", f"status_{status}"]
        if ua and any(tok in ua.lower() for tok in ("sqlmap", "nikto", "nuclei", "nmap", "gobuster", "ffuf", "dirbuster")):
            tags.append("scanner_ua")
            severity = Severity.HIGH

        return SecurityEvent(
            timestamp=parse_timestamp(m.group("ts")),
            source_type=self.name,
            event_category="web",
            action=f"http_{method.lower()}",
            outcome=outcome,
            severity=severity,
            src_ip=m.group("src_ip"),
            dst_port=443 if "443" in url else 80,
            protocol="http",
            user=user,
            url=url,
            http_method=method,
            status_code=status,
            user_agent=ua or None,
            message=f"{method} {url} -> {status}",
            raw_log=line,
            iocs=extract_iocs(line),
            tags=tags,
            extra={
                "bytes": m.group("bytes"),
                "referer": m.group("referer") or "",
            },
        )
