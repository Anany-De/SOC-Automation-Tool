"""SQLite WAL persistence layer for events, alerts, incidents, cache, and audit logs."""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path
from typing import Any

from soc_auto.models import (
    Alert,
    EnrichmentResult,
    IncidentCase,
    IncidentStatus,
    PlaybookRun,
    SecurityEvent,
    Severity,
    utc_iso,
)
from soc_auto.parsers.ioc_extractor import merge_iocs


class SOCDatabase:
    """Thread-safe SQLite storage backend for AegisSOC."""

    def __init__(self, db_path: Path) -> None:
        self.db_path = db_path
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.RLock()
        self._conn = sqlite3.connect(str(self.db_path), check_same_thread=False)
        self._conn.row_factory = sqlite3.Row
        with self._lock:
            self._conn.execute("PRAGMA journal_mode=WAL;")
            self._conn.execute("PRAGMA foreign_keys=ON;")
            self._init_schema()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def _init_schema(self) -> None:
        self._conn.executescript(
            """
            CREATE TABLE IF NOT EXISTS events (
                event_id TEXT PRIMARY KEY,
                timestamp TEXT NOT NULL,
                source_type TEXT NOT NULL,
                event_category TEXT NOT NULL,
                action TEXT NOT NULL,
                outcome TEXT NOT NULL,
                severity TEXT NOT NULL,
                src_ip TEXT,
                dst_ip TEXT,
                user TEXT,
                hostname TEXT,
                message TEXT,
                payload_json TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_events_ts ON events(timestamp DESC);
            CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);

            CREATE TABLE IF NOT EXISTS alerts (
                alert_id TEXT PRIMARY KEY,
                rule_id TEXT NOT NULL,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                mitre_tactic TEXT,
                mitre_technique TEXT,
                src_ip TEXT,
                dst_ip TEXT,
                user TEXT,
                hostname TEXT,
                event_count INTEGER NOT NULL DEFAULT 1,
                fingerprint TEXT NOT NULL,
                first_seen TEXT NOT NULL,
                last_seen TEXT NOT NULL,
                iocs_json TEXT NOT NULL,
                enrichments_json TEXT NOT NULL,
                sample_events_json TEXT NOT NULL,
                tags_json TEXT NOT NULL,
                incident_id TEXT
            );

            CREATE INDEX IF NOT EXISTS idx_alerts_fp ON alerts(fingerprint);
            CREATE INDEX IF NOT EXISTS idx_alerts_last_seen ON alerts(last_seen DESC);

            CREATE TABLE IF NOT EXISTS incidents (
                incident_id TEXT PRIMARY KEY,
                title TEXT NOT NULL,
                description TEXT NOT NULL,
                severity TEXT NOT NULL,
                status TEXT NOT NULL,
                risk_score INTEGER NOT NULL,
                assignee TEXT NOT NULL,
                primary_ip TEXT,
                primary_user TEXT,
                mitre_tactics_json TEXT NOT NULL,
                alert_ids_json TEXT NOT NULL,
                iocs_json TEXT NOT NULL,
                notes_json TEXT NOT NULL,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            );

            CREATE INDEX IF NOT EXISTS idx_incidents_updated ON incidents(updated_at DESC);

            CREATE TABLE IF NOT EXISTS playbook_runs (
                run_id TEXT PRIMARY KEY,
                playbook_id TEXT NOT NULL,
                playbook_name TEXT NOT NULL,
                alert_id TEXT NOT NULL,
                incident_id TEXT,
                dry_run INTEGER NOT NULL,
                status TEXT NOT NULL,
                started_at TEXT NOT NULL,
                finished_at TEXT NOT NULL,
                steps_json TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS ioc_cache (
                cache_key TEXT PRIMARY KEY,
                ioc TEXT NOT NULL,
                ioc_type TEXT NOT NULL,
                result_json TEXT NOT NULL,
                expires_at REAL NOT NULL
            );

            CREATE TABLE IF NOT EXISTS blocked_iocs (
                ioc TEXT PRIMARY KEY,
                ioc_type TEXT NOT NULL,
                reason TEXT NOT NULL,
                blocked_by TEXT NOT NULL,
                dry_run INTEGER NOT NULL,
                created_at TEXT NOT NULL
            );

            CREATE TABLE IF NOT EXISTS audit_log (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                timestamp TEXT NOT NULL,
                actor TEXT NOT NULL,
                action TEXT NOT NULL,
                target TEXT NOT NULL,
                details_json TEXT NOT NULL
            );
            """
        )
        self._conn.commit()

    # ------------------------------------------------------------------
    # Events
    # ------------------------------------------------------------------
    def save_events(self, events: list[SecurityEvent]) -> int:
        if not events:
            return 0
        rows = []
        for ev in events:
            d = ev.to_dict()
            rows.append(
                (
                    ev.event_id,
                    d["timestamp"],
                    ev.source_type,
                    ev.event_category,
                    ev.action,
                    ev.outcome,
                    ev.severity.value,
                    ev.src_ip,
                    ev.dst_ip,
                    ev.user,
                    ev.hostname,
                    ev.message,
                    json.dumps(d),
                )
            )
        with self._lock:
            self._conn.executemany(
                """
                INSERT OR IGNORE INTO events (
                    event_id, timestamp, source_type, event_category, action,
                    outcome, severity, src_ip, dst_ip, user, hostname, message, payload_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                rows,
            )
            self._conn.commit()
        return len(rows)

    def list_events(self, limit: int = 100, source_type: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if source_type:
                cur = self._conn.execute(
                    "SELECT payload_json FROM events WHERE source_type = ? ORDER BY timestamp DESC LIMIT ?",
                    (source_type, limit),
                )
            else:
                cur = self._conn.execute(
                    "SELECT payload_json FROM events ORDER BY timestamp DESC LIMIT ?",
                    (limit,),
                )
            return [json.loads(r["payload_json"]) for r in cur.fetchall()]

    # ------------------------------------------------------------------
    # Alerts
    # ------------------------------------------------------------------
    def upsert_alert(self, alert: Alert) -> Alert:
        with self._lock:
            existing = self._conn.execute(
                """
                SELECT alerts.* FROM alerts
                LEFT JOIN incidents ON alerts.incident_id = incidents.incident_id
                WHERE alerts.alert_id = ? OR (
                    alerts.fingerprint = ?
                    AND COALESCE(incidents.status, 'open') NOT IN ('resolved', 'false_positive')
                )
                ORDER BY (alerts.alert_id = ?) DESC, alerts.last_seen DESC LIMIT 1
                """,
                (alert.alert_id, alert.fingerprint, alert.alert_id),
            ).fetchone()

            if existing:
                merged_iocs = merge_iocs(json.loads(existing["iocs_json"]), alert.iocs)
                old_samples = json.loads(existing["sample_events_json"])
                samples = {
                    event.get("event_id") or json.dumps(event, sort_keys=True): event
                    for event in old_samples + alert.sample_events
                }
                new_samples = list(samples.values())[-5:]
                old_tags = json.loads(existing["tags_json"])
                merged_tags = list(dict.fromkeys(old_tags + alert.tags))
                new_count = int(existing["event_count"])
                if existing["alert_id"] != alert.alert_id:
                    new_count += alert.event_count
                first_seen = min(existing["first_seen"], alert.first_seen)
                last_seen = max(existing["last_seen"], alert.last_seen)
                new_score = max(int(existing["risk_score"]), alert.risk_score)
                enrichments = alert.enrichments or json.loads(existing["enrichments_json"])
                incident_id = alert.incident_id or existing["incident_id"]

                self._conn.execute(
                    """
                    UPDATE alerts SET
                        risk_score = ?,
                        event_count = ?,
                        first_seen = ?,
                        last_seen = ?,
                        iocs_json = ?,
                        enrichments_json = ?,
                        sample_events_json = ?,
                        tags_json = ?,
                        incident_id = ?
                    WHERE alert_id = ?
                    """,
                    (
                        new_score,
                        new_count,
                        first_seen,
                        last_seen,
                        json.dumps(merged_iocs),
                        json.dumps(enrichments),
                        json.dumps(new_samples),
                        json.dumps(merged_tags),
                        incident_id,
                        existing["alert_id"],
                    ),
                )
                self._conn.commit()
                alert.alert_id = existing["alert_id"]
                alert.event_count = new_count
                alert.risk_score = new_score
                alert.first_seen = first_seen
                alert.last_seen = last_seen
                alert.sample_events = new_samples
                alert.iocs = merged_iocs
                alert.enrichments = enrichments
                alert.tags = merged_tags
                alert.incident_id = incident_id
                return alert

            self._conn.execute(
                """
                INSERT INTO alerts (
                    alert_id, rule_id, title, description, severity, risk_score,
                    mitre_tactic, mitre_technique, src_ip, dst_ip, user, hostname,
                    event_count, fingerprint, first_seen, last_seen,
                    iocs_json, enrichments_json, sample_events_json, tags_json, incident_id
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert.alert_id,
                    alert.rule_id,
                    alert.title,
                    alert.description,
                    alert.severity.value,
                    alert.risk_score,
                    alert.mitre_tactic,
                    alert.mitre_technique,
                    alert.src_ip,
                    alert.dst_ip,
                    alert.user,
                    alert.hostname,
                    alert.event_count,
                    alert.fingerprint,
                    alert.first_seen,
                    alert.last_seen,
                    json.dumps(alert.iocs),
                    json.dumps(alert.enrichments),
                    json.dumps(alert.sample_events),
                    json.dumps(alert.tags),
                    alert.incident_id,
                ),
            )
            self._conn.commit()
            return alert

    def link_alert_to_incident(self, alert_id: str, incident_id: str) -> None:
        with self._lock:
            self._conn.execute(
                "UPDATE alerts SET incident_id = ? WHERE alert_id = ?",
                (incident_id, alert_id),
            )
            self._conn.commit()

    def _row_to_alert_dict(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "alert_id": r["alert_id"],
            "rule_id": r["rule_id"],
            "title": r["title"],
            "description": r["description"],
            "severity": r["severity"],
            "risk_score": r["risk_score"],
            "mitre_tactic": r["mitre_tactic"],
            "mitre_technique": r["mitre_technique"],
            "src_ip": r["src_ip"],
            "dst_ip": r["dst_ip"],
            "user": r["user"],
            "hostname": r["hostname"],
            "event_count": r["event_count"],
            "fingerprint": r["fingerprint"],
            "first_seen": r["first_seen"],
            "last_seen": r["last_seen"],
            "iocs": json.loads(r["iocs_json"]),
            "enrichments": json.loads(r["enrichments_json"]),
            "sample_events": json.loads(r["sample_events_json"]),
            "tags": json.loads(r["tags_json"]),
            "incident_id": r["incident_id"],
        }

    def list_alerts(self, limit: int = 100, severity: str | None = None) -> list[dict[str, Any]]:
        with self._lock:
            if severity:
                cur = self._conn.execute(
                    "SELECT * FROM alerts WHERE severity = ? ORDER BY last_seen DESC LIMIT ?",
                    (severity.lower(), limit),
                )
            else:
                cur = self._conn.execute(
                    "SELECT * FROM alerts ORDER BY last_seen DESC LIMIT ?",
                    (limit,),
                )
            return [self._row_to_alert_dict(r) for r in cur.fetchall()]

    def get_alert(self, alert_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute("SELECT * FROM alerts WHERE alert_id = ?", (alert_id,)).fetchone()
            return self._row_to_alert_dict(row) if row else None

    # ------------------------------------------------------------------
    # Incidents / Case Management
    # ------------------------------------------------------------------
    def create_or_update_incident_for_alert(self, alert: Alert) -> IncidentCase:
        """Correlate alert into an existing open incident (same primary IP/user) or create a new case."""
        with self._lock:
            candidate = None
            if alert.incident_id:
                candidate = self._conn.execute(
                    "SELECT * FROM incidents WHERE incident_id = ?", (alert.incident_id,)
                ).fetchone()
            if candidate is None and alert.src_ip:
                candidate = self._conn.execute(
                    "SELECT * FROM incidents WHERE primary_ip = ? AND status IN ('open', 'investigating') ORDER BY updated_at DESC LIMIT 1",
                    (alert.src_ip,),
                ).fetchone()
            if candidate is None and not alert.src_ip and alert.user:
                candidate = self._conn.execute(
                    "SELECT * FROM incidents WHERE primary_user = ? AND status IN ('open', 'investigating') ORDER BY updated_at DESC LIMIT 1",
                    (alert.user,),
                ).fetchone()

            if candidate:
                alert_ids = list(dict.fromkeys(json.loads(candidate["alert_ids_json"]) + [alert.alert_id]))
                tactics = list(
                    dict.fromkeys(
                        json.loads(candidate["mitre_tactics_json"])
                        + ([alert.mitre_tactic] if alert.mitre_tactic else [])
                    )
                )
                iocs = merge_iocs(json.loads(candidate["iocs_json"]), alert.iocs)
                notes = json.loads(candidate["notes_json"])
                new_score = max(int(candidate["risk_score"]), alert.risk_score)
                old_sev = Severity.from_str(candidate["severity"])
                new_sev = alert.severity if alert.severity.score > old_sev.score else old_sev
                now = utc_iso()

                self._conn.execute(
                    """
                    UPDATE incidents SET
                        severity = ?,
                        risk_score = ?,
                        mitre_tactics_json = ?,
                        alert_ids_json = ?,
                        iocs_json = ?,
                        updated_at = ?
                    WHERE incident_id = ?
                    """,
                    (
                        new_sev.value,
                        new_score,
                        json.dumps(tactics),
                        json.dumps(alert_ids),
                        json.dumps(iocs),
                        now,
                        candidate["incident_id"],
                    ),
                )
                self._conn.commit()
                self.link_alert_to_incident(alert.alert_id, candidate["incident_id"])
                return IncidentCase(
                    incident_id=candidate["incident_id"],
                    title=candidate["title"],
                    description=candidate["description"],
                    severity=new_sev,
                    status=IncidentStatus(candidate["status"]),
                    risk_score=new_score,
                    assignee=candidate["assignee"],
                    primary_ip=candidate["primary_ip"],
                    primary_user=candidate["primary_user"],
                    mitre_tactics=tactics,
                    alert_ids=alert_ids,
                    iocs=iocs,
                    notes=notes,
                    created_at=candidate["created_at"],
                    updated_at=now,
                )

            case = IncidentCase(
                title=f"{alert.title} ({alert.src_ip or alert.user or alert.hostname or 'unknown'})",
                description=alert.description,
                severity=alert.severity,
                status=IncidentStatus.OPEN,
                risk_score=alert.risk_score,
                primary_ip=alert.src_ip,
                primary_user=alert.user,
                mitre_tactics=[alert.mitre_tactic] if alert.mitre_tactic else [],
                alert_ids=[alert.alert_id],
                iocs=alert.iocs,
                notes=[
                    {
                        "timestamp": utc_iso(),
                        "author": "aegis-soar",
                        "note": f"Case automatically opened from alert {alert.alert_id} ({alert.rule_id}).",
                    }
                ],
            )
            self.save_incident(case)
            self.link_alert_to_incident(alert.alert_id, case.incident_id)
            return case

    def save_incident(self, case: IncidentCase) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO incidents (
                    incident_id, title, description, severity, status, risk_score,
                    assignee, primary_ip, primary_user, mitre_tactics_json,
                    alert_ids_json, iocs_json, notes_json, created_at, updated_at
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    case.incident_id,
                    case.title,
                    case.description,
                    case.severity.value,
                    case.status.value,
                    case.risk_score,
                    case.assignee,
                    case.primary_ip,
                    case.primary_user,
                    json.dumps(case.mitre_tactics),
                    json.dumps(case.alert_ids),
                    json.dumps(case.iocs),
                    json.dumps(case.notes),
                    case.created_at,
                    case.updated_at,
                ),
            )
            self._conn.commit()

    def _row_to_incident_dict(self, r: sqlite3.Row) -> dict[str, Any]:
        return {
            "incident_id": r["incident_id"],
            "title": r["title"],
            "description": r["description"],
            "severity": r["severity"],
            "status": r["status"],
            "risk_score": r["risk_score"],
            "assignee": r["assignee"],
            "primary_ip": r["primary_ip"],
            "primary_user": r["primary_user"],
            "mitre_tactics": json.loads(r["mitre_tactics_json"]),
            "alert_ids": json.loads(r["alert_ids_json"]),
            "iocs": json.loads(r["iocs_json"]),
            "notes": json.loads(r["notes_json"]),
            "created_at": r["created_at"],
            "updated_at": r["updated_at"],
        }

    def list_incidents(self, status: str | None = None, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            if status:
                cur = self._conn.execute(
                    "SELECT * FROM incidents WHERE status = ? ORDER BY updated_at DESC LIMIT ?",
                    (status.lower(), limit),
                )
            else:
                cur = self._conn.execute(
                    "SELECT * FROM incidents ORDER BY updated_at DESC LIMIT ?",
                    (limit,),
                )
            return [self._row_to_incident_dict(r) for r in cur.fetchall()]

    def get_incident(self, incident_id: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            return self._row_to_incident_dict(row) if row else None

    def update_incident(
        self,
        incident_id: str,
        status: str | None = None,
        assignee: str | None = None,
        note: str | None = None,
        author: str = "analyst",
    ) -> dict[str, Any] | None:
        with self._lock:
            row = self._conn.execute(
                "SELECT * FROM incidents WHERE incident_id = ?", (incident_id,)
            ).fetchone()
            if not row:
                return None

            new_status = IncidentStatus(status.lower()).value if status else row["status"]
            new_assignee = assignee if assignee is not None else row["assignee"]
            notes = json.loads(row["notes_json"])
            if note:
                notes.append({"timestamp": utc_iso(), "author": author, "note": note})
            now = utc_iso()

            self._conn.execute(
                """
                UPDATE incidents SET status = ?, assignee = ?, notes_json = ?, updated_at = ?
                WHERE incident_id = ?
                """,
                (new_status, new_assignee, json.dumps(notes), now, incident_id),
            )
            self._conn.commit()
            self.record_audit(
                actor=author,
                action="incident_updated",
                target=incident_id,
                details={"status": new_status, "assignee": new_assignee, "note_added": bool(note)},
            )
            return self.get_incident(incident_id)

    # ------------------------------------------------------------------
    # Playbook Runs & Blocklist & IOC Cache & Audit
    # ------------------------------------------------------------------
    def save_playbook_run(self, run: PlaybookRun) -> None:
        with self._lock:
            d = run.to_dict()
            self._conn.execute(
                """
                INSERT INTO playbook_runs (
                    run_id, playbook_id, playbook_name, alert_id, incident_id,
                    dry_run, status, started_at, finished_at, steps_json
                ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    run.run_id,
                    run.playbook_id,
                    run.playbook_name,
                    run.alert_id,
                    run.incident_id,
                    1 if run.dry_run else 0,
                    run.status,
                    run.started_at,
                    run.finished_at,
                    json.dumps(d["steps"]),
                ),
            )
            self._conn.commit()

    def list_playbook_runs(self, limit: int = 50) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute(
                "SELECT * FROM playbook_runs ORDER BY started_at DESC LIMIT ?", (limit,)
            )
            return [
                {
                    "run_id": r["run_id"],
                    "playbook_id": r["playbook_id"],
                    "playbook_name": r["playbook_name"],
                    "alert_id": r["alert_id"],
                    "incident_id": r["incident_id"],
                    "dry_run": bool(r["dry_run"]),
                    "status": r["status"],
                    "started_at": r["started_at"],
                    "finished_at": r["finished_at"],
                    "steps": json.loads(r["steps_json"]),
                }
                for r in cur.fetchall()
            ]

    def get_cached_ioc(self, ioc: str, ioc_type: str) -> EnrichmentResult | None:
        key = f"{ioc_type}:{ioc}"
        now = time.time()
        with self._lock:
            row = self._conn.execute(
                "SELECT result_json, expires_at FROM ioc_cache WHERE cache_key = ?", (key,)
            ).fetchone()
            if not row or float(row["expires_at"]) < now:
                return None
            payload = json.loads(row["result_json"])
            payload["cached"] = True
            return EnrichmentResult(**payload)

    def put_cached_ioc(self, result: EnrichmentResult, ttl_seconds: int = 3600) -> None:
        key = f"{result.ioc_type}:{result.ioc}"
        expires_at = time.time() + ttl_seconds
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO ioc_cache (cache_key, ioc, ioc_type, result_json, expires_at)
                VALUES (?, ?, ?, ?, ?)
                """,
                (key, result.ioc, result.ioc_type, json.dumps(result.to_dict()), expires_at),
            )
            self._conn.commit()

    def add_blocked_ioc(
        self, ioc: str, ioc_type: str, reason: str, blocked_by: str, dry_run: bool
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT OR REPLACE INTO blocked_iocs (ioc, ioc_type, reason, blocked_by, dry_run, created_at)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (ioc, ioc_type, reason, blocked_by, 1 if dry_run else 0, utc_iso()),
            )
            self._conn.commit()

    def list_blocked_iocs(self) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM blocked_iocs ORDER BY created_at DESC")
            return [
                {
                    "ioc": r["ioc"],
                    "ioc_type": r["ioc_type"],
                    "reason": r["reason"],
                    "blocked_by": r["blocked_by"],
                    "dry_run": bool(r["dry_run"]),
                    "created_at": r["created_at"],
                }
                for r in cur.fetchall()
            ]

    def record_audit(
        self, actor: str, action: str, target: str, details: dict[str, Any] | None = None
    ) -> None:
        with self._lock:
            self._conn.execute(
                """
                INSERT INTO audit_log (timestamp, actor, action, target, details_json)
                VALUES (?, ?, ?, ?, ?)
                """,
                (utc_iso(), actor, action, target, json.dumps(details or {})),
            )
            self._conn.commit()

    def list_audit_log(self, limit: int = 100) -> list[dict[str, Any]]:
        with self._lock:
            cur = self._conn.execute("SELECT * FROM audit_log ORDER BY id DESC LIMIT ?", (limit,))
            return [
                {
                    "id": r["id"],
                    "timestamp": r["timestamp"],
                    "actor": r["actor"],
                    "action": r["action"],
                    "target": r["target"],
                    "details": json.loads(r["details_json"]),
                }
                for r in cur.fetchall()
            ]

    def get_stats(self) -> dict[str, Any]:
        with self._lock:
            total_events = self._conn.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            total_alerts = self._conn.execute("SELECT COUNT(*) FROM alerts").fetchone()[0]
            total_incidents = self._conn.execute("SELECT COUNT(*) FROM incidents").fetchone()[0]
            open_incidents = self._conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE status IN ('open', 'investigating')"
            ).fetchone()[0]
            blocked_count = self._conn.execute("SELECT COUNT(*) FROM blocked_iocs").fetchone()[0]
            playbook_runs = self._conn.execute("SELECT COUNT(*) FROM playbook_runs").fetchone()[0]

            sev_rows = self._conn.execute(
                "SELECT severity, COUNT(*) AS cnt FROM alerts GROUP BY severity"
            ).fetchall()
            by_severity = {r["severity"]: r["cnt"] for r in sev_rows}

            tactic_rows = self._conn.execute(
                "SELECT mitre_tactic, COUNT(*) AS cnt FROM alerts WHERE mitre_tactic != '' GROUP BY mitre_tactic"
            ).fetchall()
            by_tactic = {r["mitre_tactic"]: r["cnt"] for r in tactic_rows}

            top_ips = [
                {"ip": r["src_ip"], "alerts": r["cnt"], "max_risk": r["max_risk"]}
                for r in self._conn.execute(
                    """
                    SELECT src_ip, COUNT(*) AS cnt, MAX(risk_score) AS max_risk
                    FROM alerts WHERE src_ip IS NOT NULL AND src_ip != ''
                    GROUP BY src_ip ORDER BY max_risk DESC, cnt DESC LIMIT 10
                    """
                ).fetchall()
            ]

            return {
                "total_events": total_events,
                "total_alerts": total_alerts,
                "total_incidents": total_incidents,
                "open_incidents": open_incidents,
                "blocked_iocs": blocked_count,
                "playbook_runs": playbook_runs,
                "alerts_by_severity": by_severity,
                "alerts_by_mitre_tactic": by_tactic,
                "top_source_ips": top_ips,
            }
