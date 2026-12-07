"""Log parser protocol and auto-detecting registry."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, Protocol

from soc_auto.models import SecurityEvent, Severity
from soc_auto.parsers.firewall import FirewallParser
from soc_auto.parsers.ioc_extractor import extract_iocs
from soc_auto.parsers.json_events import JsonEventParser
from soc_auto.parsers.syslog_auth import SyslogAuthParser
from soc_auto.parsers.web_access import WebAccessParser


class LogParser(Protocol):
    """Protocol implemented by all log parsers."""

    name: str

    def can_parse(self, line: str) -> bool:
        ...

    def parse(self, line: str) -> SecurityEvent | None:
        ...


class LogParserRegistry:
    """Auto-detecting multi-source log parser registry."""

    def __init__(self, parsers: list[LogParser] | None = None) -> None:
        self.parsers: list[LogParser] = parsers or [
            JsonEventParser(),
            FirewallParser(),
            SyslogAuthParser(),
            WebAccessParser(),
        ]

    def parse_line(self, line: str) -> SecurityEvent | None:
        stripped = line.strip()
        if not stripped:
            return None
        for parser in self.parsers:
            if parser.can_parse(stripped):
                event = parser.parse(stripped)
                if event is not None:
                    return event
        # Fallback generic event so no security log line is silently dropped
        return SecurityEvent(
            source_type="generic",
            event_category="general",
            action="unparsed_log",
            outcome="observed",
            severity=Severity.INFO,
            message=stripped[:300],
            raw_log=stripped,
            iocs=extract_iocs(stripped),
            tags=["generic"],
        )

    def parse_lines(self, lines: Iterable[str]) -> list[SecurityEvent]:
        events: list[SecurityEvent] = []
        for line in lines:
            ev = self.parse_line(line)
            if ev is not None:
                events.append(ev)
        return events

    def parse_text(self, content: str) -> list[SecurityEvent]:
        stripped = content.strip()
        if not stripped:
            return []
        # Support JSON array or CloudTrail {"Records": [...]} files
        if stripped.startswith("[") or (stripped.startswith("{") and '"Records"' in stripped):
            try:
                loaded = json.loads(stripped)
                if isinstance(loaded, dict) and isinstance(loaded.get("Records"), list):
                    loaded = loaded["Records"]
                if isinstance(loaded, list):
                    return self.parse_lines(json.dumps(item) for item in loaded)
            except json.JSONDecodeError:
                pass
        return self.parse_lines(content.splitlines())

    def parse_path(self, target: Path) -> list[SecurityEvent]:
        if target.is_file():
            return self.parse_text(target.read_text(encoding="utf-8", errors="replace"))
        if target.is_dir():
            events: list[SecurityEvent] = []
            for file_path in sorted(target.rglob("*")):
                if file_path.is_file() and file_path.suffix.lower() in {".log", ".txt", ".json", ".jsonl", ".ndjson", ""}:
                    events.extend(self.parse_text(file_path.read_text(encoding="utf-8", errors="replace")))
            return events
        raise FileNotFoundError(f"Log path not found: {target}")
