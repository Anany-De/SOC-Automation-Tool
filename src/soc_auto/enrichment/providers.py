"""Threat intelligence provider clients and local threat feed matcher."""

from __future__ import annotations

import base64
from pathlib import Path
from typing import Any

import httpx
import yaml

from soc_auto.models import EnrichmentResult
from soc_auto.parsers.ioc_extractor import is_internal_ip


class LocalThreatFeed:
    """Offline IOC allowlist and malicious threat intelligence feed."""

    def __init__(self, feed_path: Path | None = None) -> None:
        self.allow_ips: set[str] = {"127.0.0.1", "::1"}
        self.allow_domains: set[str] = {"localhost"}
        self.malicious_ips: dict[str, dict[str, Any]] = {}
        self.malicious_domains: dict[str, dict[str, Any]] = {}
        self.malicious_hashes: dict[str, dict[str, Any]] = {}
        if feed_path and feed_path.is_file():
            self._load(feed_path)

    def _load(self, path: Path) -> None:
        data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
        allow = data.get("allowlist") or {}
        self.allow_ips.update(str(ip) for ip in allow.get("ips", []))
        self.allow_domains.update(str(d).lower() for d in allow.get("domains", []))
        self.malicious_ips = {str(k): dict(v) for k, v in (data.get("malicious_ips") or {}).items()}
        self.malicious_domains = {
            str(k).lower(): dict(v) for k, v in (data.get("malicious_domains") or {}).items()
        }
        self.malicious_hashes = {
            str(k).lower(): dict(v) for k, v in (data.get("malicious_hashes") or {}).items()
        }

    def lookup(self, ioc: str, ioc_type: str) -> EnrichmentResult | None:
        val = ioc.strip()
        if ioc_type == "ip":
            if val in self.allow_ips:
                return EnrichmentResult(
                    ioc=val,
                    ioc_type="ip",
                    risk_score=0,
                    reputation="benign",
                    sources=["local_allowlist"],
                    tags=["allowlisted"],
                    summary="Allowlisted IP address.",
                )
            if hit := self.malicious_ips.get(val):
                score = int(hit.get("score", 85))
                return EnrichmentResult(
                    ioc=val,
                    ioc_type="ip",
                    risk_score=score,
                    reputation="malicious" if score >= 70 else "suspicious",
                    sources=["local_threat_feed"],
                    tags=list(hit.get("tags", [])),
                    summary=str(hit.get("label", "Listed in local threat feed")),
                    details=hit,
                )
            if is_internal_ip(val):
                return EnrichmentResult(
                    ioc=val,
                    ioc_type="ip",
                    risk_score=5,
                    reputation="benign",
                    sources=["rfc1918_check"],
                    tags=["internal_network"],
                    summary="Internal/private IP address.",
                )

        if ioc_type == "domain":
            low = val.lower()
            if low in self.allow_domains:
                return EnrichmentResult(
                    ioc=low,
                    ioc_type="domain",
                    risk_score=0,
                    reputation="benign",
                    sources=["local_allowlist"],
                    tags=["allowlisted"],
                    summary="Allowlisted domain.",
                )
            if hit := self.malicious_domains.get(low):
                score = int(hit.get("score", 85))
                return EnrichmentResult(
                    ioc=low,
                    ioc_type="domain",
                    risk_score=score,
                    reputation="malicious" if score >= 70 else "suspicious",
                    sources=["local_threat_feed"],
                    tags=list(hit.get("tags", [])),
                    summary=str(hit.get("label", "Listed in local malicious domain feed")),
                    details=hit,
                )

        if ioc_type in {"md5", "sha1", "sha256"}:
            if hit := self.malicious_hashes.get(val.lower()):
                score = int(hit.get("score", 90))
                rep = "malicious" if score >= 70 else ("suspicious" if score >= 40 else "benign")
                return EnrichmentResult(
                    ioc=val.lower(),
                    ioc_type=ioc_type,
                    risk_score=score,
                    reputation=rep,
                    sources=["local_threat_feed"],
                    tags=list(hit.get("tags", [])),
                    summary=str(hit.get("label", "Matched local hash feed")),
                    details=hit,
                )
        return None


async def query_virustotal(
    client: httpx.AsyncClient, ioc: str, ioc_type: str, api_key: str
) -> dict[str, Any] | None:
    """Query VirusTotal v3 API for IP, domain, URL, or file hash."""
    if not api_key:
        return None
    headers = {"x-apikey": api_key}
    if ioc_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{ioc}"
    elif ioc_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{ioc}"
    elif ioc_type in {"md5", "sha1", "sha256"}:
        url = f"https://www.virustotal.com/api/v3/files/{ioc}"
    elif ioc_type == "url":
        url_id = base64.urlsafe_b64encode(ioc.encode()).decode().rstrip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
    else:
        return None

    resp = await client.get(url, headers=headers, timeout=8.0)
    if resp.status_code != 200:
        return None
    attrs = resp.json().get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats") or {}
    malicious = int(stats.get("malicious", 0))
    suspicious = int(stats.get("suspicious", 0))
    harmless = int(stats.get("harmless", 0))
    total = max(malicious + suspicious + harmless + int(stats.get("undetected", 0)), 1)
    score = min(100, int(((malicious * 1.0 + suspicious * 0.5) / total) * 200))
    return {
        "source": "virustotal",
        "score": score,
        "malicious_votes": malicious,
        "suspicious_votes": suspicious,
        "reputation": attrs.get("reputation", 0),
        "country": attrs.get("country"),
        "as_owner": attrs.get("as_owner"),
    }


async def query_abuseipdb(
    client: httpx.AsyncClient, ioc: str, ioc_type: str, api_key: str
) -> dict[str, Any] | None:
    """Query AbuseIPDB v2 API for IP reputation."""
    if not api_key or ioc_type != "ip":
        return None
    resp = await client.get(
        "https://api.abuseipdb.com/api/v2/check",
        headers={"Key": api_key, "Accept": "application/json"},
        params={"ipAddress": ioc, "maxAgeInDays": "90"},
        timeout=8.0,
    )
    if resp.status_code != 200:
        return None
    data = resp.json().get("data", {})
    return {
        "source": "abuseipdb",
        "score": int(data.get("abuseConfidenceScore", 0)),
        "total_reports": int(data.get("totalReports", 0)),
        "isp": data.get("isp"),
        "country": data.get("countryCode"),
        "usage_type": data.get("usageType"),
        "is_tor": bool(data.get("isTor", False)),
    }


async def query_otx(
    client: httpx.AsyncClient, ioc: str, ioc_type: str, api_key: str
) -> dict[str, Any] | None:
    """Query AlienVault OTX API for IP, domain, or hash pulses."""
    if not api_key:
        return None
    section = {"ip": "IPv4", "domain": "domain", "md5": "file", "sha1": "file", "sha256": "file"}.get(
        ioc_type
    )
    if not section:
        return None
    resp = await client.get(
        f"https://otx.alienvault.com/api/v1/indicators/{section}/{ioc}/general",
        headers={"X-OTX-API-KEY": api_key},
        timeout=8.0,
    )
    if resp.status_code != 200:
        return None
    data = resp.json()
    pulses = int(data.get("pulse_info", {}).get("count", 0))
    score = min(100, pulses * 20)
    return {
        "source": "alienvault_otx",
        "score": score,
        "pulse_count": pulses,
        "country": data.get("country_name"),
    }


def heuristic_fallback(ioc: str, ioc_type: str) -> EnrichmentResult:
    """Deterministic offline enrichment heuristic when no feed or external API answers."""
    score = 20
    tags = ["heuristic"]
    summary = f"No threat feed match for {ioc_type} '{ioc}'."

    if ioc_type == "domain":
        low = ioc.lower()
        suspicious_tlds = (".xyz", ".top", ".tk", ".ml", ".ga", ".cf", ".pw", ".click", ".buzz")
        if low.endswith(suspicious_tlds):
            score = 65
            tags.append("suspicious_tld")
            summary = f"Domain uses high-risk TLD ({low.rsplit('.', 1)[-1]})."
        elif any(tok in low for tok in ("login", "verify", "update", "c2", "telemetry", "secure-")):
            score = 60
            tags.append("suspicious_keyword")
            summary = "Domain contains phishing/C2-associated naming pattern."
    elif ioc_type == "url":
        low = ioc.lower()
        if any(tok in low for tok in ("cmd=", "union+select", "/etc/passwd", "../", ".exe", ".ps1")):
            score = 78
            tags.append("malicious_url_pattern")
            summary = "URL exhibits exploit or payload delivery pattern."
    elif ioc_type == "ip":
        score = 35
        summary = "Public IP with no local feed match (configure VT/AbuseIPDB/OTX keys for live reputation)."

    reputation = "malicious" if score >= 70 else ("suspicious" if score >= 45 else "unknown")
    return EnrichmentResult(
        ioc=ioc,
        ioc_type=ioc_type,
        risk_score=score,
        reputation=reputation,
        sources=["offline_heuristic"],
        tags=tags,
        summary=summary,
    )
