"""YAML-driven SOAR playbook loader and execution engine."""

from __future__ import annotations

from dataclasses import dataclass, field
from pathlib import Path
import re
from typing import Any

import yaml

from soc_auto.models import Alert, PlaybookRun, PlaybookStepResult, utc_iso
from soc_auto.playbooks.actions import PlaybookActionExecutor
from soc_auto.storage.database import SOCDatabase

_COND_RE = re.compile(r"^\s*([a-zA-Z_][a-zA-Z0-9_]*)\s*(>=|<=|==|!=|>|<|in)\s*(.+?)\s*$")


@dataclass(slots=True)
class PlaybookStep:
    name: str
    action: str
    when: str = ""
    params: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class Playbook:
    playbook_id: str
    name: str
    description: str = ""
    enabled: bool = True
    triggers: dict[str, Any] = field(default_factory=dict)
    steps: list[PlaybookStep] = field(default_factory=list)
    source_file: str = ""

    @classmethod
    def from_dict(cls, data: dict[str, Any], source_file: str = "") -> Playbook:
        for req in ("id", "name"):
            if not data.get(req):
                raise ValueError(f"Playbook missing '{req}' in {source_file or '<dict>'}")

        steps: list[PlaybookStep] = []
        for idx, raw_step in enumerate(data.get("steps") or [], start=1):
            if not raw_step.get("action"):
                raise ValueError(f"Playbook '{data['id']}' step {idx} missing 'action'")
            steps.append(
                PlaybookStep(
                    name=str(raw_step.get("name") or f"step_{idx}_{raw_step['action']}"),
                    action=str(raw_step["action"]),
                    when=str(raw_step.get("when", "")),
                    params=dict(raw_step.get("params") or {}),
                )
            )
        return cls(
            playbook_id=str(data["id"]),
            name=str(data["name"]),
            description=str(data.get("description", "")),
            enabled=bool(data.get("enabled", True)),
            triggers=dict(data.get("triggers") or {}),
            steps=steps,
            source_file=source_file,
        )

    def matches_alert(self, alert: Alert) -> bool:
        if not self.enabled:
            return False
        trig = self.triggers
        if not trig:
            return True

        rule_ids = [str(r) for r in trig.get("rule_ids", [])]
        if rule_ids and alert.rule_id not in rule_ids:
            return False

        severities = {str(s).lower() for s in trig.get("severities", [])}
        if severities and alert.severity.value not in severities:
            return False

        tactics = {str(t).lower() for t in trig.get("mitre_tactics", [])}
        if tactics and alert.mitre_tactic.lower() not in tactics:
            return False

        tags = {str(t).lower() for t in trig.get("tags", [])}
        if tags and not tags.intersection({t.lower() for t in alert.tags}):
            return False

        min_risk = trig.get("min_risk_score")
        if min_risk is not None and alert.risk_score < int(min_risk):
            return False

        return True


def load_playbooks(playbooks_dir: Path) -> list[Playbook]:
    """Load and validate all YAML playbooks from a directory."""
    if not playbooks_dir.exists():
        return []
    playbooks: list[Playbook] = []
    for path in sorted(playbooks_dir.glob("*.y*ml")):
        raw = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not raw:
            continue
        pb = Playbook.from_dict(raw, source_file=str(path))
        if pb.enabled:
            playbooks.append(pb)
    return playbooks


def evaluate_condition(expr: str, alert: Alert) -> bool:
    """Safely evaluate a simple playbook step condition without eval()."""
    if not expr.strip():
        return True
    m = _COND_RE.match(expr)
    if not m:
        return True

    var_name, op, raw_val = m.groups()
    has_malicious = any(e.get("reputation") == "malicious" for e in alert.enrichments)
    context: dict[str, Any] = {
        "risk_score": alert.risk_score,
        "event_count": alert.event_count,
        "severity": alert.severity.value,
        "has_malicious_ioc": has_malicious,
        "has_src_ip": bool(alert.src_ip),
        "has_user": bool(alert.user),
        "rule_id": alert.rule_id,
    }
    actual = context.get(var_name)
    if actual is None:
        return False

    if op == "in":
        cleaned = raw_val.strip("[]() ")
        choices = {c.strip().strip("'\"").lower() for c in cleaned.split(",") if c.strip()}
        return str(actual).lower() in choices

    val_clean = raw_val.strip().strip("'\"")
    if isinstance(actual, bool):
        expected_bool = val_clean.lower() in {"true", "1", "yes"}
        return actual == expected_bool if op == "==" else actual != expected_bool

    if isinstance(actual, (int, float)):
        try:
            num_exp = float(val_clean)
        except ValueError:
            return False
        if op == ">=":
            return actual >= num_exp
        if op == "<=":
            return actual <= num_exp
        if op == ">":
            return actual > num_exp
        if op == "<":
            return actual < num_exp
        if op == "==":
            return actual == num_exp
        if op == "!=":
            return actual != num_exp

    if op == "==":
        return str(actual).lower() == val_clean.lower()
    if op == "!=":
        return str(actual).lower() != val_clean.lower()
    return False


class PlaybookEngine:
    """Matches alerts to SOAR playbooks and executes response steps."""

    def __init__(
        self,
        playbooks: list[Playbook],
        executor: PlaybookActionExecutor,
        db: SOCDatabase,
        default_dry_run: bool = True,
    ) -> None:
        self.playbooks = playbooks
        self.executor = executor
        self.db = db
        self.default_dry_run = default_dry_run

    def matching_playbooks(self, alert: Alert) -> list[Playbook]:
        return [pb for pb in self.playbooks if pb.matches_alert(alert)]

    async def run_playbook(
        self, playbook: Playbook, alert: Alert, dry_run: bool | None = None
    ) -> PlaybookRun:
        is_dry = self.default_dry_run if dry_run is None else dry_run
        run = PlaybookRun(
            playbook_id=playbook.playbook_id,
            playbook_name=playbook.name,
            alert_id=alert.alert_id,
            incident_id=alert.incident_id,
            dry_run=is_dry,
            status="running",
            started_at=utc_iso(),
        )

        any_failed = False
        for step in playbook.steps:
            if not evaluate_condition(step.when, alert):
                run.steps.append(
                    PlaybookStepResult(
                        step_name=step.name,
                        action=step.action,
                        status="skipped",
                        message=f"Condition not met: {step.when}",
                    )
                )
                continue

            try:
                res = await self.executor.execute_action(
                    step_name=step.name,
                    action=step.action,
                    params=step.params,
                    alert=alert,
                    dry_run=is_dry,
                )
            except Exception as exc:
                res = PlaybookStepResult(
                    step_name=step.name,
                    action=step.action,
                    status="failed",
                    message=f"Action failed ({type(exc).__name__}).",
                )
            run.steps.append(res)
            if res.status == "failed":
                any_failed = True
            run.incident_id = alert.incident_id

        run.status = "completed_with_errors" if any_failed else "completed"
        run.finished_at = utc_iso()
        self.db.save_playbook_run(run)
        return run

    async def handle_alert(self, alert: Alert, dry_run: bool | None = None) -> list[PlaybookRun]:
        runs: list[PlaybookRun] = []
        for pb in self.matching_playbooks(alert):
            runs.append(await self.run_playbook(pb, alert, dry_run=dry_run))
        return runs
