"""Structured JSON / NDJSON log parser (CloudTrail, Windows/Sysmon, Generic JSON)."""

from __future__ import annotations

import json
from typing import Any

from soc_auto.models import SecurityEvent, Severity, parse_timestamp
from soc_auto.parsers.ioc_extractor import extract_iocs


def _first_present(data: dict[str, Any], *keys: str) -> Any:
    for k in keys:
        if k in data and data[k] not in (None, ""):
            return data[k]
    return None


class JsonEventParser:
    """Parses JSON-formatted security logs (CloudTrail, Endpoint/Sysmon, Generic)."""

    name = "json_event"

    def can_parse(self, line: str) -> bool:
        stripped = line.strip()
        return stripped.startswith("{") and stripped.endswith("}")

    def parse(self, line: str) -> SecurityEvent | None:
        try:
            payload = json.loads(line)
        except json.JSONDecodeError:
            return None
        if not isinstance(payload, dict):
            return None

        # Detect AWS CloudTrail schema
        if "eventName" in payload and "eventSource" in payload:
            return self._parse_cloudtrail(payload, line)

        # Detect Windows / Sysmon / Endpoint JSON schema
        if any(k in payload for k in ("EventID", "event_id", "CommandLine", "command_line", "Image", "process")):
            return self._parse_endpoint(payload, line)

        return self._parse_generic_json(payload, line)

    def _parse_cloudtrail(self, data: dict[str, Any], raw: str) -> SecurityEvent:
        event_name = str(data.get("eventName", "cloudtrail_event"))
        event_source = str(data.get("eventSource", "aws"))
        user_identity = data.get("userIdentity") or {}
        user = _first_present(
            user_identity,
            "userName",
            "arn",
            "principalId",
            "type",
        )
        error_code = data.get("errorCode")
        outcome = "failure" if error_code else "success"
        sev = Severity.MEDIUM if error_code else Severity.INFO
        if event_name in {
            "AttachUserPolicy",
            "AttachRolePolicy",
            "CreateAccessKey",
            "PutUserPolicy",
            "StopLogging",
            "DeleteTrail",
            "ConsoleLogin",
        }:
            sev = Severity.HIGH if "Delete" in event_name or "Stop" in event_name or "Policy" in event_name else Severity.MEDIUM

        return SecurityEvent(
            timestamp=parse_timestamp(data.get("eventTime")),
            source_type="cloudtrail",
            event_category="cloud_iam",
            action=event_name,
            outcome=outcome,
            severity=sev,
            src_ip=data.get("sourceIPAddress"),
            user=str(user) if user else None,
            hostname=None,
            process=event_source,
            user_agent=data.get("userAgent"),
            message=f"AWS {event_source}: {event_name} by {user or 'unknown'}",
            raw_log=raw,
            iocs=extract_iocs(raw),
            tags=["cloudtrail", "aws", event_name.lower()],
            extra=data,
        )

    def _parse_endpoint(self, data: dict[str, Any], raw: str) -> SecurityEvent:
        cmd = _first_present(data, "CommandLine", "command_line", "command")
        proc = _first_present(data, "Image", "process", "ProcessName")
        user = _first_present(data, "User", "user", "TargetUserName", "SubjectUserName")
        host = _first_present(data, "Computer", "hostname", "host", "WorkstationName")
        event_id = _first_present(data, "EventID", "event_id", "Channel")
        action = _first_present(data, "action", "EventType") or f"event_{event_id or 'endpoint'}"
        sev = Severity.from_str(_first_present(data, "severity", "level"))
        if cmd and any(tok in str(cmd).lower() for tok in ("-enc", "encodedcommand", "mimikatz", "sekurlsa", "invoke-expression", "iex(")):
            sev = Severity.CRITICAL

        return SecurityEvent(
            timestamp=parse_timestamp(_first_present(data, "UtcTime", "timestamp", "@timestamp", "time")),
            source_type="endpoint_json",
            event_category="endpoint",
            action=str(action),
            outcome=str(_first_present(data, "outcome", "status") or "observed"),
            severity=sev,
            src_ip=_first_present(data, "SourceIp", "src_ip", "IpAddress"),
            dst_ip=_first_present(data, "DestinationIp", "dst_ip"),
            dst_port=int(data["DestinationPort"]) if str(data.get("DestinationPort", "")).isdigit() else None,
            user=str(user) if user else None,
            hostname=str(host) if host else None,
            process=str(proc) if proc else None,
            command=str(cmd) if cmd else None,
            message=str(_first_present(data, "message", "Description") or f"{proc or 'endpoint'} -> {cmd or action}"),
            raw_log=raw,
            iocs=extract_iocs(raw),
            tags=["endpoint", "json"],
            extra=data,
        )

    def _parse_generic_json(self, data: dict[str, Any], raw: str) -> SecurityEvent:
        return SecurityEvent(
            timestamp=parse_timestamp(_first_present(data, "timestamp", "@timestamp", "time", "ts")),
            source_type=str(data.get("source_type") or "json_event"),
            event_category=str(data.get("event_category") or data.get("category") or "general"),
            action=str(data.get("action") or data.get("event") or "json_log"),
            outcome=str(data.get("outcome") or data.get("status") or "unknown"),
            severity=Severity.from_str(data.get("severity") or data.get("level")),
            src_ip=data.get("src_ip") or data.get("source_ip") or data.get("ip"),
            dst_ip=data.get("dst_ip") or data.get("dest_ip"),
            src_port=int(data["src_port"]) if str(data.get("src_port", "")).isdigit() else None,
            dst_port=int(data["dst_port"]) if str(data.get("dst_port", "")).isdigit() else None,
            protocol=data.get("protocol"),
            user=data.get("user") or data.get("username"),
            hostname=data.get("hostname") or data.get("host"),
            process=data.get("process"),
            command=data.get("command"),
            url=data.get("url"),
            http_method=data.get("http_method"),
            status_code=int(data["status_code"]) if str(data.get("status_code", "")).isdigit() else None,
            user_agent=data.get("user_agent"),
            message=str(data.get("message") or data.get("msg") or raw[:200]),
            raw_log=raw,
            iocs=extract_iocs(raw),
            tags=[str(t) for t in data.get("tags", [])] if isinstance(data.get("tags"), list) else ["json"],
            extra=data,
        )
