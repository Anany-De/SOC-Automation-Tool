"""Tests for SQLite persistence and Starlette ASGI REST API."""

from pathlib import Path

from starlette.testclient import TestClient

from soc_auto.api.app import create_app
from soc_auto.config import SOCConfig


def _test_config(tmp_path: Path, api_token: str = "") -> SOCConfig:
    return SOCConfig(
        db_path=tmp_path / "api.db",
        rules_dir=Path("rules"),
        playbooks_dir=Path("playbooks"),
        threat_feeds_file=Path("config/threat_feeds.yml"),
        blocked_ips_file=tmp_path / "blocked_ips.json",
        alert_sink_file=tmp_path / "alerts.jsonl",
        dry_run=True,
        offline_enrich=True,
        api_token=api_token,
    )


def test_api_end_to_end_flow(tmp_path: Path):
    app = create_app(_test_config(tmp_path))
    with TestClient(app) as client:
        assert client.get("/").status_code == 200
        assert client.get("/docs").status_code == 200
        assert client.get("/openapi.json").json()["openapi"] == "3.1.0"

        health = client.get("/api/v1/health").json()
        assert health["status"] == "ok"
        assert health["rules_loaded"] >= 9
        assert health["playbooks_loaded"] >= 4

        demo = client.post("/api/v1/demo", json={})
        assert demo.status_code == 200
        demo_data = demo.json()
        assert demo_data["events_ingested"] > 20
        assert demo_data["alerts_triggered"] >= 7
        assert demo_data["playbook_runs"] >= 4

        stats = client.get("/api/v1/stats").json()
        assert stats["total_alerts"] == demo_data["alerts_triggered"]
        assert stats["open_incidents"] >= 1

        incidents = client.get("/api/v1/incidents").json()["incidents"]
        assert len(incidents) >= 1
        inc_id = incidents[0]["incident_id"]

        patched = client.patch(
            f"/api/v1/incidents/{inc_id}",
            json={"status": "investigating", "assignee": "anany", "note": "Triaged in test"},
        )
        assert patched.status_code == 200
        assert patched.json()["incident"]["status"] == "investigating"
        assert patched.json()["incident"]["assignee"] == "anany"

        enriched = client.post("/api/v1/enrich", json={"ioc": "update-cdn-telemetry.xyz"})
        assert enriched.status_code == 200
        assert enriched.json()["reputation"] == "malicious"


def test_api_bearer_token_enforcement(tmp_path: Path):
    app = create_app(_test_config(tmp_path, api_token="super-secret-token"))
    with TestClient(app) as client:
        # Public GET endpoints work
        assert client.get("/api/v1/health").status_code == 200
        # Mutating POST rejected without token
        assert client.post("/api/v1/enrich", json={"ioc": "8.8.8.8"}).status_code == 401
        assert (
            client.post(
                "/api/v1/enrich",
                json={"ioc": "8.8.8.8"},
                headers={"Authorization": "Bearer wrong-token"},
            ).status_code
            == 403
        )
        ok = client.post(
            "/api/v1/enrich",
            json={"ioc": "8.8.8.8"},
            headers={"Authorization": "Bearer super-secret-token"},
        )
        assert ok.status_code == 200


def test_live_collector_with_authenticated_dashboard_api(tmp_path: Path):
    from time import monotonic, sleep

    cfg = _test_config(tmp_path, api_token="test-token")
    log = tmp_path / "telemetry.log"
    log.touch()
    cfg.watch_paths = (log,)
    cfg.watch_from_start = True
    headers = {"Authorization": "Bearer test-token"}

    with TestClient(create_app(cfg)) as client:
        assert client.get("/api/v1/stats").status_code == 401
        assert client.get("/api/v1/stream").status_code == 401
        assert client.get("/manifest.webmanifest").status_code == 200
        assert client.get("/icon-192.png").headers["content-type"] == "image/png"
        assert client.get("/api/v1/events?limit=nope", headers=headers).status_code == 400
        assert client.post("/api/v1/ingest", json=[], headers=headers).status_code == 400

        log.write_text(Path("samples/mixed_attack.log").read_text())
        deadline = monotonic() + 5
        while monotonic() < deadline:
            stats = client.get("/api/v1/stats", headers=headers).json()
            if stats["total_incidents"] and stats["playbook_runs"]:
                break
            sleep(0.05)

        assert stats["total_events"] > 0
        assert stats["total_alerts"] > 0
        assert stats["total_incidents"] > 0
        assert stats["playbook_runs"] > 0
        runs = client.get("/api/v1/playbooks", headers=headers).json()["runs"]
        assert all(run["dry_run"] for run in runs)


def test_portfolio_demo_uses_only_seeded_read_only_data(tmp_path: Path):
    cfg = _test_config(tmp_path, api_token="production-token")
    app = create_app(cfg, portfolio_demo=True)
    with TestClient(app) as client:
        assert not cfg.db_path.exists()
        assert client.get("/api/v1/health").json()["portfolio_demo"]
        stats = client.get("/api/v1/stats").json()
        assert stats["total_incidents"] and stats["playbook_runs"]
        incident = client.get("/api/v1/incidents").json()["incidents"][0]
        path = f'/api/v1/incidents/{incident["incident_id"]}'
        assert client.get(path).json()["alerts"]
        assert client.patch(path, json={"status": "resolved"}).status_code == 405
        assert client.post("/api/v1/ingest", json={"logs": "no writes"}).status_code == 404
        assert client.get("/api/v1/stream").status_code == 404


def test_workspace_starts_empty_and_never_shares_visitor_logs():
    from soc_auto.api.workspace import create_workspace_app

    # Two independent cookie jars use the same server.
    app = create_workspace_app()
    with TestClient(app, base_url="https://example.test") as first:
        second = TestClient(app, base_url="https://example.test")
        assert first.get("/api/v1/stats").status_code == 401
        landing = first.get("/")
        assert landing.status_code == 200
        assert "Secure" in landing.headers["set-cookie"]
        assert first.get("/api/v1/stats").json()["total_events"] == 0
        assert second.get("/").status_code == 200
        assert first.post("/api/v1/demo", json={}).status_code == 404

        result = first.post("/api/v1/ingest", json={"logs": Path("samples/mixed_attack.log").read_text()})
        assert result.status_code == 200
        assert result.json()["events_ingested"] > 0
        assert result.json()["alerts_triggered"] > 0
        assert all(run["dry_run"] for run in result.json()["runs"])
        assert second.get("/api/v1/stats").json()["total_events"] == 0
        assert first.post("/api/v1/ingest", json={"logs": "x" * (129 * 1024)}).status_code == 413
        assert first.post("/api/v1/workspace/reset", headers={"Origin": "https://other.test"}).status_code == 403

        assert first.post("/api/v1/workspace/reset", headers={"Origin": "https://example.test"}).status_code == 204
        assert first.get("/api/v1/stats").status_code == 401
        assert first.get("/").status_code == 200
        assert first.get("/api/v1/stats").json()["total_events"] == 0
