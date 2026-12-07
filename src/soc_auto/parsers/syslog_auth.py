"""Linux Syslog / Auth (sshd, sudo, PAM, useradd) log parser."""

from __future__ import annotations

import re

from soc_auto.models import SecurityEvent, Severity, parse_timestamp
from soc_auto.parsers.ioc_extractor import extract_iocs

_SYSLOG_PREFIX_RE = re.compile(
    r"^(?P<ts>(?:[A-Z][a-z]{2}\s+\d{1,2}\s+\d{2}:\d{2}:\d{2}|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:?\d{2})?))\s+"
    r"(?P<host>\S+)\s+"
    r"(?P<proc>[a-zA-Z0-9_.\-/]+)(?:\[(?P<pid>\d+)\])?:\s*"
    r"(?P<msg>.+)$"
)

_SSH_FAIL_RE = re.compile(
    r"Failed\s+(?P<method>\S+)\s+for\s+(?:(?P<invalid>invalid user)\s+)?(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)",
    re.IGNORECASE,
)
_SSH_INVALID_RE = re.compile(
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)(?:\s+port\s+(?P<port>\d+))?",
    re.IGNORECASE,
)
_SSH_ACCEPT_RE = re.compile(
    r"Accepted\s+(?P<method>\S+)\s+for\s+(?P<user>\S+)\s+from\s+(?P<ip>\S+)\s+port\s+(?P<port>\d+)",
    re.IGNORECASE,
)
_SUDO_RE = re.compile(
    r"^\s*(?P<user>\S+)\s*:.*TTY=(?P<tty>\S+)\s*;\s*PWD=(?P<pwd>[^;]+)\s*;\s*USER=(?P<target_user>\S+)\s*;\s*COMMAND=(?P<cmd>.+)$"
)
_USERADD_RE = re.compile(r"new user:\s*name=(?P<user>[^,\s]+)", re.IGNORECASE)
_PAM_FAIL_RE = re.compile(r"pam_unix\([^)]+\):\s*authentication failure;.*rhost=(?P<ip>\S*)(?:.*user=(?P<user>\S+))?")


class SyslogAuthParser:
    """Parses Linux syslog, sshd, sudo, PAM, and account management logs."""

    name = "syslog_auth"

    def can_parse(self, line: str) -> bool:
        m = _SYSLOG_PREFIX_RE.match(line)
        if not m:
            return False
        proc = m.group("proc").lower()
        msg = m.group("msg")
        # Defer UFW / kernel firewall logs to FirewallParser
        if "[UFW " in msg or ("IN=" in msg and "OUT=" in msg and "PROTO=" in msg):
            return False
        return proc in {"sshd", "sudo", "su", "useradd", "usermod", "passwd", "systemd-logind", "login"} or "pam_unix" in msg

    def parse(self, line: str) -> SecurityEvent | None:
        m = _SYSLOG_PREFIX_RE.match(line)
        if not m:
            return None

        ts = parse_timestamp(m.group("ts"))
        host = m.group("host")
        proc = m.group("proc").lower()
        msg = m.group("msg").strip()

        event = SecurityEvent(
            timestamp=ts,
            source_type=self.name,
            event_category="authentication",
            hostname=host,
            process=proc,
            message=msg,
            raw_log=line,
            iocs=extract_iocs(line),
        )

        if ssh_fail := _SSH_FAIL_RE.search(msg):
            event.action = "ssh_login"
            event.outcome = "failure"
            event.severity = Severity.MEDIUM if ssh_fail.group("invalid") else Severity.LOW
            event.user = ssh_fail.group("user")
            event.src_ip = ssh_fail.group("ip")
            event.src_port = int(ssh_fail.group("port"))
            event.dst_port = 22
            event.protocol = "ssh"
            event.tags = ["ssh", "auth_failure"]
            if ssh_fail.group("invalid"):
                event.tags.append("invalid_user")
            return event

        if ssh_inv := _SSH_INVALID_RE.search(msg):
            event.action = "ssh_invalid_user"
            event.outcome = "failure"
            event.severity = Severity.MEDIUM
            event.user = ssh_inv.group("user")
            event.src_ip = ssh_inv.group("ip")
            if ssh_inv.group("port"):
                event.src_port = int(ssh_inv.group("port"))
            event.dst_port = 22
            event.protocol = "ssh"
            event.tags = ["ssh", "invalid_user", "auth_failure"]
            return event

        if ssh_ok := _SSH_ACCEPT_RE.search(msg):
            event.action = "ssh_login"
            event.outcome = "success"
            event.severity = Severity.INFO
            event.user = ssh_ok.group("user")
            event.src_ip = ssh_ok.group("ip")
            event.src_port = int(ssh_ok.group("port"))
            event.dst_port = 22
            event.protocol = "ssh"
            event.tags = ["ssh", "auth_success"]
            return event

        if sudo_m := _SUDO_RE.search(msg):
            event.event_category = "privilege_escalation"
            event.action = "sudo_exec"
            event.outcome = "success"
            event.severity = Severity.LOW
            event.user = sudo_m.group("user")
            event.command = sudo_m.group("cmd").strip()
            event.extra["target_user"] = sudo_m.group("target_user")
            event.extra["pwd"] = sudo_m.group("pwd").strip()
            event.tags = ["sudo", "privilege_escalation"]
            return event

        if ua_m := _USERADD_RE.search(msg):
            event.event_category = "account_management"
            event.action = "user_created"
            event.outcome = "success"
            event.severity = Severity.MEDIUM
            event.user = ua_m.group("user")
            event.tags = ["useradd", "persistence"]
            return event

        if pam_m := _PAM_FAIL_RE.search(msg):
            event.action = "pam_auth"
            event.outcome = "failure"
            event.severity = Severity.LOW
            event.src_ip = pam_m.group("ip") or None
            event.user = pam_m.group("user") or None
            event.tags = ["pam", "auth_failure"]
            return event

        event.action = f"{proc}_event"
        return event
