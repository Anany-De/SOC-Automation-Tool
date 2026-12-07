"""Tests for end-to-end SOCPipeline and Rich CLI commands."""

from pathlib import Path

from soc_auto import cli


def test_cli_demo_scan_rules_playbooks_incidents(tmp_path: Path, monkeypatch):
    db_path = tmp_path / "cli.db"
    report_path = tmp_path / "report.md"
    monkeypatch.setenv("SOC_DB_PATH", str(db_path))
    monkeypatch.setenv("SOC_BLOCKED_IPS_FILE", str(tmp_path / "blocked.json"))
    monkeypatch.setenv("SOC_ALERT_SINK_FILE", str(tmp_path / "alerts.jsonl"))
    monkeypatch.setenv("SOC_OFFLINE_ENRICH", "true")

    assert cli.main(["rules", "validate"]) == 0
    assert cli.main(["rules", "list"]) == 0
    assert cli.main(["playbooks", "list"]) == 0
    assert cli.main(["enrich", "185.220.101.42"]) == 0
    assert cli.main(["demo", "--report", str(report_path)]) == 0
    assert report_path.is_file()
    report_text = report_path.read_text(encoding="utf-8")
    assert "AegisSOC Incident & Threat Report" in report_text
    assert "SSH Brute Force" in report_text

    assert cli.main(["scan", "samples"]) == 0
    assert cli.main(["incidents", "list"]) == 0


def test_log_tail_preserves_partial_lines_and_drains_rotated_file(tmp_path: Path):
    from soc_auto.collector import LogTail

    path = tmp_path / "app.log"
    path.write_bytes(b"old\n")
    tail = LogTail(path)
    try:
        assert tail.read() == ""
        with path.open("ab") as stream:
            stream.write(b"partial")
        assert tail.read() == ""
        with path.open("ab") as stream:
            stream.write(b" line\n")
        path.rename(tmp_path / "app.log.1")
        path.write_bytes(b"rotated\n")
        assert tail.read() == "partial line\n"
        assert tail.read() == ""
        assert tail.read() == "rotated\n"
    finally:
        tail.close()


def test_android_tailscale_mode_requires_token_and_binds_loopback(monkeypatch):
    from starlette.testclient import TestClient

    monkeypatch.setenv("SOC_API_TOKEN", "")
    args = ["serve", "--android-tailscale-ip", "100.101.102.103"]
    assert cli.main(args) == 1

    monkeypatch.setenv("SOC_API_TOKEN", "vpn-test-token")
    monkeypatch.setenv("SOC_DB_PATH", ":memory:")

    def check_server(app, *, host, port, **options):
        assert host == "127.0.0.1"
        assert port == 8080
        with TestClient(app, base_url="http://100.101.102.103:8080") as client:
            assert client.get("/").status_code == 200
            assert client.get("/api/v1/stats").status_code == 401
            headers = {"Authorization": "Bearer vpn-test-token"}
            assert client.get("/api/v1/stats", headers=headers).status_code == 200
            assert client.get("/", headers={"Host": "unrelated.test"}).status_code == 400

    monkeypatch.setattr(cli.uvicorn, "run", check_server)
    assert cli.main(args) == 0


def test_proxied_server_requires_token_and_reads_configured_sources(tmp_path, monkeypatch):
    monkeypatch.setenv("SOC_DB_PATH", ":memory:")
    monkeypatch.setenv("SOC_API_TOKEN", "")
    assert cli.main(["serve", "--require-token"]) == 1

    import json

    log = tmp_path / "events with spaces.jsonl"
    monkeypatch.setenv("SOC_API_TOKEN", "proxy-test-token")
    monkeypatch.setenv("SOC_WATCH_PATHS", json.dumps([str(log)]))
    monkeypatch.setenv("SOC_WATCH_FROM_START", "true")

    def check_server(app, *, host, **options):
        assert host == "127.0.0.1"
        assert app.state.config.watch_paths == (log,)
        assert app.state.config.watch_from_start
        app.state.pipeline.close()

    monkeypatch.setattr(cli.uvicorn, "run", check_server)
    assert cli.main(["serve", "--require-token", "--watch", str(log)]) == 0
