"""Tests for Threat Intelligence enrichment, caching, and SOAR playbook execution."""

import asyncio
from pathlib import Path

import httpx

from soc_auto.alerting import AlertDispatcher
from soc_auto.config import SOCConfig
from soc_auto.enrichment import EnrichmentEngine
from soc_auto.models import Alert, Severity
from soc_auto.playbooks import PlaybookActionExecutor, PlaybookEngine, evaluate_condition, load_playbooks
from soc_auto.storage import SOCDatabase


def _make_config(tmp_path: Path) -> SOCConfig:
    return SOCConfig(
        db_path=tmp_path / "test.db",
        rules_dir=Path("rules"),
        playbooks_dir=Path("playbooks"),
        threat_feeds_file=Path("config/threat_feeds.yml"),
        blocked_ips_file=tmp_path / "blocked_ips.json",
        alert_sink_file=tmp_path / "alerts.jsonl",
        dry_run=True,
        offline_enrich=True,
    )


def test_local_threat_feed_and_cache(tmp_path: Path):
    cfg = _make_config(tmp_path)
    db = SOCDatabase(cfg.db_path)
    try:
        engine = EnrichmentEngine(cfg, db=db)

        mal = asyncio.run(engine.enrich_ioc("185.220.101.42"))
        assert mal.reputation == "malicious"
        assert mal.risk_score >= 90
        assert not mal.cached

        # Second call hits SQLite cache
        mal_cached = asyncio.run(engine.enrich_ioc("185.220.101.42"))
        assert mal_cached.cached is True
        assert mal_cached.risk_score == mal.risk_score

        priv = asyncio.run(engine.enrich_ioc("10.0.1.5"))
        assert priv.reputation == "benign"
    finally:
        db.close()


def test_external_provider_mock_transport(tmp_path: Path):
    cfg = _make_config(tmp_path)
    cfg.offline_enrich = False
    cfg.vt_api_key = "test-vt-key"
    cfg.abuseipdb_api_key = "test-abuse-key"

    def handler(request: httpx.Request) -> httpx.Response:
        if "virustotal.com" in str(request.url):
            return httpx.Response(
                200,
                json={"data": {"attributes": {"last_analysis_stats": {"malicious": 12, "suspicious": 2, "harmless": 50, "undetected": 10}}}},
            )
        if "abuseipdb.com" in str(request.url):
            return httpx.Response(200, json={"data": {"abuseConfidenceScore": 87, "totalReports": 42}})
        return httpx.Response(404)

    db = SOCDatabase(cfg.db_path)
    try:
        async def run():
            async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
                engine = EnrichmentEngine(cfg, db=db, http_client=client)
                return await engine.enrich_ioc("203.0.113.55", "ip")

        res = asyncio.run(run())
        assert res.reputation == "malicious"
        assert res.risk_score == 87
        assert "virustotal" in res.sources
        assert "abuseipdb" in res.sources
    finally:
        db.close()


def test_playbook_conditions_and_execution(tmp_path: Path):
    cfg = _make_config(tmp_path)
    db = SOCDatabase(cfg.db_path)
    try:
        playbooks = load_playbooks(cfg.playbooks_dir)
        assert len(playbooks) >= 4

        enrichment = EnrichmentEngine(cfg, db=db)
        dispatcher = AlertDispatcher(cfg)
        executor = PlaybookActionExecutor(cfg, db, enrichment, dispatcher)
        pb_engine = PlaybookEngine(playbooks, executor, db, default_dry_run=True)

        alert = Alert(
            rule_id="SOC-AUTH-002",
            title="Successful SSH Login After Brute Force Failures",
            severity=Severity.CRITICAL,
            risk_score=95,
            src_ip="185.220.101.42",
            user="deploy",
            mitre_tactic="Initial Access",
            iocs={"ips": ["185.220.101.42"]},
        )
        assert evaluate_condition("risk_score >= 75", alert) is True
        assert evaluate_condition("severity in [high, critical]", alert) is True
        assert evaluate_condition("risk_score < 50", alert) is False

        db.upsert_alert(alert)
        runs = asyncio.run(pb_engine.handle_alert(alert, dry_run=False))
        assert len(runs) == 1
        run = runs[0]
        assert run.status == "completed"
        assert alert.incident_id is not None
        blocked = db.list_blocked_iocs()
        assert any(b["ioc"] == "185.220.101.42" and not b["dry_run"] for b in blocked)
        assert cfg.blocked_ips_file.is_file()
        assert cfg.alert_sink_file.is_file()
    finally:
        db.close()


def test_containment_requires_connector_confirmation(tmp_path: Path):
    cfg = _make_config(tmp_path)
    cfg.containment_webhook_url = "https://gateway.test/contain"
    cfg.containment_webhook_token = "connector-test-token"
    db = SOCDatabase(cfg.db_path)
    requests = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(202, json={"applied": len(requests) == 2})

    async def run():
        async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as client:
            executor = PlaybookActionExecutor(
                cfg, db, EnrichmentEngine(cfg, db=db), AlertDispatcher(cfg), http_client=client
            )
            alert = Alert(hostname="test-endpoint")
            for dry_run, expected in ((True, "dry_run"), (False, "failed"), (False, "executed")):
                result = await executor.execute_action(
                    "isolate", "quarantine_host", {}, alert, dry_run=dry_run
                )
                assert result.status == expected

    try:
        asyncio.run(run())
        assert len(requests) == 2
        assert requests[0].headers["authorization"] == "Bearer connector-test-token"
    finally:
        db.close()
