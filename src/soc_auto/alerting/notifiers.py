"""Alert dispatchers for Slack, Discord, generic webhooks, SMTP email, and JSONL sink."""

from __future__ import annotations

from email.message import EmailMessage
import json
import smtplib
from typing import Any

import httpx

from soc_auto.config import SOCConfig
from soc_auto.models import Alert, utc_iso


def build_slack_payload(alert: Alert) -> dict[str, Any]:
    """Build a Slack Block Kit message for an alert."""
    emoji = {
        "critical": ":rotating_light:",
        "high": ":red_circle:",
        "medium": ":large_orange_diamond:",
        "low": ":large_blue_diamond:",
        "info": ":information_source:",
    }.get(alert.severity.value, ":warning:")

    return {
        "text": f"[{alert.severity.value.upper()}] {alert.title}",
        "blocks": [
            {
                "type": "header",
                "text": {
                    "type": "plain_text",
                    "text": f"{emoji} AegisSOC Alert: {alert.title[:120]}",
                },
            },
            {
                "type": "section",
                "fields": [
                    {"type": "mrkdwn", "text": f"*Severity:*\n`{alert.severity.value.upper()}`"},
                    {"type": "mrkdwn", "text": f"*Risk Score:*\n`{alert.risk_score}/100`"},
                    {"type": "mrkdwn", "text": f"*Source IP:*\n`{alert.src_ip or 'N/A'}`"},
                    {"type": "mrkdwn", "text": f"*User / Host:*\n`{alert.user or alert.hostname or 'N/A'}`"},
                    {"type": "mrkdwn", "text": f"*MITRE:*\n`{alert.mitre_tactic or 'N/A'} ({alert.mitre_technique or '-'})`"},
                    {"type": "mrkdwn", "text": f"*Incident ID:*\n`{alert.incident_id or 'Pending'}`"},
                ],
            },
            {
                "type": "section",
                "text": {"type": "mrkdwn", "text": f"*Description:*\n{alert.description or 'Detected suspicious activity.'}"},
            },
        ],
    }


def build_discord_payload(alert: Alert) -> dict[str, Any]:
    """Build a Discord rich embed payload for an alert."""
    color = {
        "critical": 0xDC2626,
        "high": 0xEA580C,
        "medium": 0xD97706,
        "low": 0x2563EB,
        "info": 0x6B7280,
    }.get(alert.severity.value, 0xD97706)

    return {
        "username": "AegisSOC",
        "embeds": [
            {
                "title": f"[{alert.severity.value.upper()}] {alert.title}",
                "description": alert.description or "Security alert triggered.",
                "color": color,
                "fields": [
                    {"name": "Alert ID", "value": alert.alert_id, "inline": True},
                    {"name": "Risk Score", "value": f"{alert.risk_score}/100", "inline": True},
                    {"name": "Source IP", "value": alert.src_ip or "N/A", "inline": True},
                    {"name": "User", "value": alert.user or "N/A", "inline": True},
                    {"name": "MITRE", "value": f"{alert.mitre_tactic} {alert.mitre_technique}".strip() or "N/A", "inline": True},
                    {"name": "Incident", "value": alert.incident_id or "N/A", "inline": True},
                ],
                "timestamp": utc_iso(),
            }
        ],
    }


class AlertDispatcher:
    """Dispatches alerts to configured notification channels."""

    def __init__(self, config: SOCConfig, http_client: httpx.AsyncClient | None = None) -> None:
        self.config = config
        self.http_client = http_client

    async def dispatch(
        self, alert: Alert, channels: list[str] | None = None, dry_run: bool | None = None
    ) -> dict[str, str]:
        is_dry = self.config.dry_run if dry_run is None else dry_run
        requested = channels or ["sink", "slack", "discord", "webhook", "email"]
        results: dict[str, str] = {}

        # Always record to local JSONL alert sink for traceability
        if "sink" in requested:
            self.config.alert_sink_file.parent.mkdir(parents=True, exist_ok=True)
            record = {"dispatched_at": utc_iso(), "dry_run": is_dry, "alert": alert.to_dict()}
            with self.config.alert_sink_file.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(record) + "\n")
            results["sink"] = "written"

        if is_dry:
            for ch in requested:
                if ch != "sink":
                    results[ch] = "dry_run"
            return results

        owns_client = self.http_client is None
        client = self.http_client or httpx.AsyncClient()
        try:
            if "slack" in requested and self.config.slack_webhook_url:
                resp = await client.post(
                    self.config.slack_webhook_url, json=build_slack_payload(alert), timeout=8.0
                )
                results["slack"] = f"http_{resp.status_code}"

            if "discord" in requested and self.config.discord_webhook_url:
                resp = await client.post(
                    self.config.discord_webhook_url, json=build_discord_payload(alert), timeout=8.0
                )
                results["discord"] = f"http_{resp.status_code}"

            if "webhook" in requested and self.config.generic_webhook_url:
                resp = await client.post(
                    self.config.generic_webhook_url, json=alert.to_dict(), timeout=8.0
                )
                results["webhook"] = f"http_{resp.status_code}"
        finally:
            if owns_client:
                await client.aclose()

        if "email" in requested and self.config.smtp_host and self.config.smtp_to:
            self._send_email(alert)
            results["email"] = "sent"

        return results

    def _send_email(self, alert: Alert) -> None:
        msg = EmailMessage()
        msg["Subject"] = f"[AegisSOC {alert.severity.value.upper()}] {alert.title}"
        msg["From"] = self.config.smtp_from
        msg["To"] = self.config.smtp_to
        msg.set_content(
            f"Alert ID: {alert.alert_id}\n"
            f"Rule: {alert.rule_id}\n"
            f"Severity: {alert.severity.value.upper()} (Risk {alert.risk_score}/100)\n"
            f"Source IP: {alert.src_ip or 'N/A'}\n"
            f"User: {alert.user or 'N/A'}\n"
            f"MITRE: {alert.mitre_tactic} {alert.mitre_technique}\n"
            f"Incident: {alert.incident_id or 'N/A'}\n\n"
            f"{alert.description}\n"
        )
        with smtplib.SMTP(self.config.smtp_host, self.config.smtp_port, timeout=10) as srv:
            if self.config.smtp_use_tls:
                srv.starttls()
            if self.config.smtp_user and self.config.smtp_password:
                srv.login(self.config.smtp_user, self.config.smtp_password)
            srv.send_message(msg)
