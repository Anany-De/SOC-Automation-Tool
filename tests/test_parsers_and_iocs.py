"""Tests for multi-source log parsers and IOC extraction."""

from soc_auto.models import Severity
from soc_auto.parsers import LogParserRegistry, classify_ioc, extract_iocs


def test_ioc_extractor_filters_private_and_extracts_types():
    text = (
        "Connection from 185.220.101.42 and internal 10.0.0.5 to "
        "https://update-cdn-telemetry.xyz/stage2.sh by admin@evil.top "
        "hash 44d88612fea8a8f36de82e1278abb02f CVE-2024-3094 script.py"
    )
    iocs = extract_iocs(text)
    assert iocs["ips"] == ["185.220.101.42"]
    assert "update-cdn-telemetry.xyz" in iocs["domains"]
    assert "script.py" not in iocs.get("domains", [])
    assert iocs["urls"] == ["https://update-cdn-telemetry.xyz/stage2.sh"]
    assert iocs["md5"] == ["44d88612fea8a8f36de82e1278abb02f"]
    assert iocs["emails"] == ["admin@evil.top"]
    assert iocs["cves"] == ["CVE-2024-3094"]


def test_classify_ioc():
    assert classify_ioc("185.220.101.42") == "ip"
    assert classify_ioc("update-cdn-telemetry.xyz") == "domain"
    assert classify_ioc("https://example.com/a") == "url"
    assert classify_ioc("44d88612fea8a8f36de82e1278abb02f") == "md5"
    assert classify_ioc("CVE-2021-44228") == "cve"


def test_syslog_web_firewall_cloudtrail_endpoint_parsers():
    reg = LogParserRegistry()

    ssh_line = "2026-12-07T10:00:00+00:00 host1 sshd[10]: Failed password for invalid user admin from 185.220.101.42 port 51000 ssh2"
    ev_ssh = reg.parse_line(ssh_line)
    assert ev_ssh is not None
    assert ev_ssh.source_type == "syslog_auth"
    assert ev_ssh.action == "ssh_login"
    assert ev_ssh.outcome == "failure"
    assert ev_ssh.user == "admin"
    assert ev_ssh.src_ip == "185.220.101.42"

    web_line = '91.92.240.118 - - [07/Dec/2026:10:01:10 +0000] "GET /admin/login.php HTTP/1.1" 404 512 "-" "sqlmap/1.8"'
    ev_web = reg.parse_line(web_line)
    assert ev_web is not None
    assert ev_web.source_type == "web_access"
    assert ev_web.status_code == 404
    assert ev_web.severity == Severity.HIGH
    assert "scanner_ua" in ev_web.tags

    fw_line = "2026-12-07T10:01:30+00:00 fw1 kernel: [UFW BLOCK] IN=eth0 OUT= SRC=198.51.100.77 DST=10.0.1.15 PROTO=TCP SPT=60123 DPT=4444"
    ev_fw = reg.parse_line(fw_line)
    assert ev_fw is not None
    assert ev_fw.source_type == "firewall"
    assert ev_fw.dst_port == 4444
    assert ev_fw.outcome == "blocked"

    cloud_line = '{"eventTime": "2026-12-07T10:02:15Z", "eventSource": "iam.amazonaws.com", "eventName": "AttachUserPolicy", "sourceIPAddress": "198.51.100.77", "userIdentity": {"userName": "ci-bot"}}'
    ev_cloud = reg.parse_line(cloud_line)
    assert ev_cloud is not None
    assert ev_cloud.source_type == "cloudtrail"
    assert ev_cloud.action == "AttachUserPolicy"
    assert ev_cloud.user == "ci-bot"

    end_line = '{"UtcTime": "2026-12-07T10:02:05Z", "EventID": 1, "Computer": "WS-01", "User": "jdoe", "CommandLine": "powershell.exe -Enc AAAA"}'
    ev_end = reg.parse_line(end_line)
    assert ev_end is not None
    assert ev_end.source_type == "endpoint_json"
    assert ev_end.severity == Severity.CRITICAL
