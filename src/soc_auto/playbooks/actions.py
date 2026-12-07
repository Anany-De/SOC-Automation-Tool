"""SOAR playbook containment, enrichment, and notification action adapters."""

from __future__ import annotations

import ipaddress
import json
from typing import Any

import httpx

from soc_auto.alerting.notifiers import AlertDispatcher
from soc_auto.config import SOCConfig
from soc_auto.enrichment.engine import EnrichmentEngine
from soc_auto.models import Alert, PlaybookStepResult, utc_iso
from soc_auto.parsers.ioc_extractor import is_internal_ip
from soc_auto.storage.database import SOCDatabase


class PlaybookActionExecutor:
    """Executes individual SOAR playbook actions with dry-run safety and audit logging."""

    def __init__(
        self,
        config: SOCConfig,
        db: SOCDatabase,
        enrichment: EnrichmentEngine,
        dispatcher: AlertDispatcher,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.enrichment = enrichment
        self.dispatcher = dispatcher
        self.http_client = http_client

    async def execute_action(
        self,
        step_name: str,
        action: str,
        params: dict[str, Any],
        alert: Alert,
        dry_run: bool,
    ) -> PlaybookStepResult:
        handler = getattr(self, f"_action_{action}", None)
        if handler is None:
            return PlaybookStepResult(
                step_name=step_name,
                action=action,
                status="failed",
                message=f"Unknown playbook action '{action}'",
            )
        return await handler(step_name, params, alert, dry_run)

    async def _action_enrich_iocs(
        self, step_name: str, params: dict[str, Any], alert: Alert, dry_run: bool
    ) -> PlaybookStepResult:
        if not alert.enrichments:
            await self.enrichment.enrich_alert(alert)
            self.db.upsert_alert(alert)
        return PlaybookStepResult(
            step_name=step_name,
            action="enrich_iocs",
            status="executed",
            message=f"Enriched {len(alert.enrichments)} IOC(s); alert risk_score={alert.risk_score}.",
            details={"count": len(alert.enrichments), "risk_score": alert.risk_score},
        )

    async def _action_create_case(
        self, step_name: str, params: dict[str, Any], alert: Alert, dry_run: bool
    ) -> PlaybookStepResult:
        case = self.db.create_or_update_incident_for_alert(alert)
        alert.incident_id = case.incident_id
        if params.get("assignee") and case.assignee == "unassigned":
            self.db.update_incident(case.incident_id, assignee=str(params["assignee"]), author="aegis-soar")
        return PlaybookStepResult(
            step_name=step_name,
            action="create_case",
            status="executed",
            message=f"Linked alert to incident {case.incident_id} ({case.status.value}).",
            details={"incident_id": case.incident_id},
        )

    async def _request_containment(
        self, step_name: str, action: str, target: str, alert: Alert, dry_run: bool
    ) -> PlaybookStepResult:
        details = {"target": target, "alert_id": alert.alert_id}
        status = "dry_run"
        message = f"Would request {action} for {target}."
        if not dry_run:
            url = self.config.containment_webhook_url
            status = "skipped"
            message = "Containment connector is unconfigured."
            if url:
                token = self.config.containment_webhook_token
                headers = {"Authorization": f"Bearer {token}"} if token else {}
                payload = {"action": action, "incident_id": alert.incident_id, **details}

                async def send(client: httpx.AsyncClient) -> httpx.Response:
                    return await client.post(
                        url, json=payload, headers=headers, timeout=8.0, follow_redirects=False
                    )

                status = "failed"
                message = "Containment connector did not confirm application."
                try:
                    if self.http_client is None:
                        async with httpx.AsyncClient() as client:
                            response = await send(client)
                    else:
                        response = await send(self.http_client)
                    if response.is_success:
                        result = response.json()
                        if isinstance(result, dict) and result.get("applied") is True:
                            status = "executed"
                            message = f"Connector confirmed {action} for {target}."
                except (httpx.HTTPError, ValueError):
                    pass

        self.db.record_audit(
            actor="aegis-soar",
            action=action,
            target=target,
            details={**details, "status": status, "dry_run": dry_run},
        )
        if status == "executed" and alert.incident_id:
            self.db.update_incident(alert.incident_id, note=message, author="aegis-soar")
        return PlaybookStepResult(
            step_name=step_name, action=action, status=status, message=message, details=details
        )

    async def _action_block_ip(
        self, step_name: str, params: dict[str, Any], alert: Alert, dry_run: bool
    ) -> PlaybookStepResult:
        target_ip = str(params.get("ip") or "").strip()
        if not target_ip:
            if alert.src_ip and not is_internal_ip(alert.src_ip):
                target_ip = alert.src_ip
            elif alert.dst_ip and not is_internal_ip(alert.dst_ip):
                target_ip = alert.dst_ip
            else:
                ext_ips = [ip for ip in alert.iocs.get("ips", []) if not is_internal_ip(ip)]
                target_ip = ext_ips[0] if ext_ips else (alert.src_ip or "")
        target_ip = target_ip.strip()
        if not target_ip:
            return PlaybookStepResult(
                step_name=step_name,
                action="block_ip",
                status="skipped",
                message="No external IP present on alert to block.",
            )

        try:
            target_ip = str(ipaddress.ip_address(target_ip))
        except ValueError:
            return PlaybookStepResult(
                step_name=step_name,
                action="block_ip",
                status="failed",
                message=f"Invalid IP address '{target_ip}'.",
            )

        if is_internal_ip(target_ip):
            return PlaybookStepResult(
                step_name=step_name,
                action="block_ip",
                status="skipped",
                message=f"Refusing to block private/loopback IP '{target_ip}'.",
            )

        if target_ip in self.enrichment.local_feed.allow_ips:
            return PlaybookStepResult(
                step_name=step_name,
                action="block_ip",
                status="skipped",
                message=f"IP '{target_ip}' is allowlisted.",
            )

        reason = str(params.get("reason") or f"{alert.title} ({alert.rule_id})")
        self.db.add_blocked_ioc(
            ioc=target_ip,
            ioc_type="ip",
            reason=reason,
            blocked_by=alert.rule_id or "playbook",
            dry_run=dry_run,
        )
        self._sync_blocked_ips_file()
        return await self._request_containment(step_name, "block_ip", target_ip, alert, dry_run)

    def _sync_blocked_ips_file(self) -> None:
        items = self.db.list_blocked_iocs()
        self.config.blocked_ips_file.parent.mkdir(parents=True, exist_ok=True)
        self.config.blocked_ips_file.write_text(
            json.dumps({"updated_at": utc_iso(), "blocked_iocs": items}, indent=2),
            encoding="utf-8",
        )

    async def _action_disable_user(
        self, step_name: str, params: dict[str, Any], alert: Alert, dry_run: bool
    ) -> PlaybookStepResult:
        user = str(params.get("user") or alert.user or "").strip()
        if not user:
            return PlaybookStepResult(
                step_name=step_name,
                action="disable_user",
                status="skipped",
                message="No username on alert.",
            )
        if user.casefold() in {"root", "administrator", "system"} and not params.get("allow_privileged", False):
            return PlaybookStepResult(
                step_name=step_name,
                action="disable_user",
                status="skipped",
                message=f"Protected account '{user}' requires manual approval.",
            )

        return await self._request_containment(step_name, "disable_user", user, alert, dry_run)

    async def _action_quarantine_host(
        self, step_name: str, params: dict[str, Any], alert: Alert, dry_run: bool
    ) -> PlaybookStepResult:
        host = str(params.get("hostname") or alert.hostname or "").strip()
        if not host:
            return PlaybookStepResult(
                step_name=step_name,
                action="quarantine_host",
                status="skipped",
                message="No hostname on alert.",
            )
        return await self._request_containment(step_name, "quarantine_host", host, alert, dry_run)

    async def _action_send_alert(
        self, step_name: str, params: dict[str, Any], alert: Alert, dry_run: bool
    ) -> PlaybookStepResult:
        channels = params.get("channels")
        res = await self.dispatcher.dispatch(alert, channels=channels, dry_run=dry_run)
        failed = any(value.startswith("http_") and not value.startswith("http_2") for value in res.values())
        status = "failed" if failed else "dry_run" if dry_run else "executed" if res else "skipped"
        return PlaybookStepResult(
            step_name=step_name,
            action="send_alert",
            status=status,
            message=f"Dispatched alert notifications: {res}",
            details=res,
        )

    async def _action_run_webhook(
        self, step_name: str, params: dict[str, Any], alert: Alert, dry_run: bool
    ) -> PlaybookStepResult:
        url = str(params.get("url") or "").strip()
        if not url:
            return PlaybookStepResult(
                step_name=step_name,
                action="run_webhook",
                status="skipped",
                message="No webhook URL provided.",
            )
        if dry_run:
            return PlaybookStepResult(
                step_name=step_name,
                action="run_webhook",
                status="dry_run",
                message=f"[DRY-RUN] Would POST alert payload to {url}.",
                details={"url": url},
            )
        owns_client = self.http_client is None
        client = self.http_client or httpx.AsyncClient()
        try:
            resp = await client.post(url, json={"alert": alert.to_dict(), "params": params}, timeout=8.0)
            return PlaybookStepResult(
                step_name=step_name,
                action="run_webhook",
                status="executed" if resp.is_success else "failed",
                message=f"Webhook {url} returned HTTP {resp.status_code}.",
                details={"status_code": resp.status_code},
            )
        finally:
            if owns_client:
                await client.aclose()
