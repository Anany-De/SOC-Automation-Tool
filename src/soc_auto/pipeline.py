"""End-to-end SOC automation pipeline: Parse -> Detect -> Enrich -> Playbooks -> Store."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from soc_auto.alerting.notifiers import AlertDispatcher
from soc_auto.config import SOCConfig
from soc_auto.detection.correlator import CorrelationEngine
from soc_auto.detection.rules import load_rules
from soc_auto.enrichment.engine import EnrichmentEngine
from soc_auto.models import Alert, PlaybookRun, SecurityEvent, utc_iso
from soc_auto.parsers.base import LogParserRegistry
from soc_auto.playbooks.actions import PlaybookActionExecutor
from soc_auto.playbooks.engine import PlaybookEngine, load_playbooks
from soc_auto.storage.database import SOCDatabase


@dataclass(slots=True)
class PipelineSummary:
    """Result summary produced by a pipeline run."""

    events_ingested: int = 0
    alerts_triggered: int = 0
    playbook_runs: int = 0
    incidents_affected: list[str] = field(default_factory=list)
    alerts: list[Alert] = field(default_factory=list)
    runs: list[PlaybookRun] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "events_ingested": self.events_ingested,
            "alerts_triggered": self.alerts_triggered,
            "playbook_runs": self.playbook_runs,
            "incidents_affected": self.incidents_affected,
            "alerts": [a.to_dict() for a in self.alerts],
            "runs": [r.to_dict() for r in self.runs],
        }


class SOCPipeline:
    """Orchestrates ingestion, detection, enrichment, SOAR playbooks, and persistence."""

    def __init__(self, config: SOCConfig) -> None:
        self.config = config
        self.db = SOCDatabase(config.db_path)
        self.parsers = LogParserRegistry()
        self.rules = load_rules(config.rules_dir)
        self.correlator = CorrelationEngine(self.rules)
        self.enrichment = EnrichmentEngine(config, db=self.db)
        self.dispatcher = AlertDispatcher(config)
        self.playbooks = load_playbooks(config.playbooks_dir)
        self.executor = PlaybookActionExecutor(config, self.db, self.enrichment, self.dispatcher)
        self.playbook_engine = PlaybookEngine(
            self.playbooks, self.executor, self.db, default_dry_run=config.dry_run
        )

    def close(self) -> None:
        self.db.close()

    def reload_rules_and_playbooks(self) -> None:
        self.rules = load_rules(self.config.rules_dir)
        self.correlator = CorrelationEngine(self.rules)
        self.playbooks = load_playbooks(self.config.playbooks_dir)
        self.playbook_engine.playbooks = self.playbooks

    async def process_text(
        self,
        raw_text: str,
        enrich: bool = True,
        run_playbooks: bool = True,
        dry_run: bool | None = None,
    ) -> PipelineSummary:
        events = self.parsers.parse_text(raw_text)
        return await self.process_events(
            events, enrich=enrich, run_playbooks=run_playbooks, dry_run=dry_run
        )

    async def process_path(
        self,
        target: Path,
        enrich: bool = True,
        run_playbooks: bool = True,
        dry_run: bool | None = None,
    ) -> PipelineSummary:
        events = self.parsers.parse_path(target)
        return await self.process_events(
            events, enrich=enrich, run_playbooks=run_playbooks, dry_run=dry_run
        )

    async def process_events(
        self,
        events: list[SecurityEvent],
        enrich: bool = True,
        run_playbooks: bool = True,
        dry_run: bool | None = None,
    ) -> PipelineSummary:
        summary = PipelineSummary()
        if not events:
            return summary

        summary.events_ingested = self.db.save_events(events)
        alerts = self.correlator.process_events(events)

        incident_ids: list[str] = []
        for alert in alerts:
            if enrich:
                await self.enrichment.enrich_alert(alert)
            stored_alert = self.db.upsert_alert(alert)
            case = self.db.create_or_update_incident_for_alert(stored_alert)
            stored_alert.incident_id = case.incident_id

            if stored_alert.incident_id and stored_alert.incident_id not in incident_ids:
                incident_ids.append(stored_alert.incident_id)

            summary.alerts.append(stored_alert)
            if run_playbooks:
                runs = await self.playbook_engine.handle_alert(stored_alert, dry_run=dry_run)
                summary.runs.extend(runs)

        summary.alerts_triggered = len(summary.alerts)
        summary.playbook_runs = len(summary.runs)
        summary.incidents_affected = incident_ids
        return summary

    def export_markdown_report(self, output_path: Path) -> Path:
        """Export a comprehensive SOC executive & technical incident report in Markdown."""
        stats = self.db.get_stats()
        alerts = self.db.list_alerts(limit=50)
        incidents = self.db.list_incidents(limit=50)
        blocked = self.db.list_blocked_iocs()
        runs = self.db.list_playbook_runs(limit=30)

        lines = [
            "# AegisSOC Incident & Threat Report",
            "",
            f"Generated: `{utc_iso()}`",
            "",
            "## Executive Metrics",
            f"- **Total Events Analyzed:** {stats['total_events']}",
            f"- **Alerts Triggered:** {stats['total_alerts']}",
            f"- **Total Incidents:** {stats['total_incidents']} (Open/Investigating: {stats['open_incidents']})",
            f"- **Playbook Executions:** {stats['playbook_runs']}",
            f"- **IP Block Requests:** {stats['blocked_iocs']}",
            "",
            "## Alerts Summary",
            "| Alert ID | Severity | Risk | Rule | Title | Source IP | User | Count |",
            "|---|---|---:|---|---|---|---|---:|",
        ]
        for a in alerts:
            lines.append(
                f"| `{a['alert_id']}` | **{a['severity'].upper()}** | {a['risk_score']} | `{a['rule_id']}` | "
                f"{a['title']} | `{a['src_ip'] or '-'}` | `{a['user'] or '-'}` | {a['event_count']} |"
            )

        lines.extend(["", "## Incident Cases"])
        for inc in incidents:
            lines.extend(
                [
                    f"### {inc['incident_id']} — {inc['title']}",
                    f"- **Status:** `{inc['status']}` | **Severity:** `{inc['severity'].upper()}` | **Risk:** {inc['risk_score']}/100 | **Assignee:** `{inc['assignee']}`",
                    f"- **MITRE Tactics:** {', '.join(inc['mitre_tactics']) or 'N/A'}",
                    f"- **Linked Alerts:** {', '.join(inc['alert_ids'])}",
                    "",
                ]
            )

        if blocked:
            lines.extend(
                [
                    "## IP Block Requests",
                    "| IOC | Type | Mode | Reason |",
                    "|---|---|---|---|",
                ]
            )
            for b in blocked:
                mode = "dry-run" if b["dry_run"] else "requested"
                lines.append(f"| `{b['ioc']}` | {b['ioc_type']} | {mode} | {b['reason']} |")

        if runs:
            lines.extend(["", "## SOAR Playbook Executions"])
            for r in runs:
                lines.append(
                    f"- `{r['run_id']}` **{r['playbook_name']}** on `{r['alert_id']}` -> `{r['status']}` (dry_run={r['dry_run']})"
                )

        output_path.parent.mkdir(parents=True, exist_ok=True)
        output_path.write_text("\n".join(lines) + "\n", encoding="utf-8")
        return output_path
