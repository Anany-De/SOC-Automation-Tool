"""Threat intelligence enrichment orchestrator with SQLite TTL caching."""

from __future__ import annotations

import asyncio
from typing import Any

import httpx

from soc_auto.config import SOCConfig
from soc_auto.enrichment.providers import (
    LocalThreatFeed,
    heuristic_fallback,
    query_abuseipdb,
    query_otx,
    query_virustotal,
)
from soc_auto.models import Alert, EnrichmentResult, Severity
from soc_auto.parsers.ioc_extractor import classify_ioc
from soc_auto.storage.database import SOCDatabase


class EnrichmentEngine:
    """Enriches IOCs using local threat feeds, external TI APIs, and TTL cache."""

    def __init__(
        self,
        config: SOCConfig,
        db: SOCDatabase | None = None,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self.config = config
        self.db = db
        self.http_client = http_client
        self.local_feed = LocalThreatFeed(config.threat_feeds_file)

    async def enrich_ioc(self, ioc: str, ioc_type: str | None = None) -> EnrichmentResult:
        """Enrich a single IOC asynchronously with cache and offline fallback."""
        clean = ioc.strip()
        resolved_type = ioc_type or classify_ioc(clean)

        if self.db is not None:
            cached = self.db.get_cached_ioc(clean, resolved_type)
            if cached is not None:
                return cached

        local_hit = self.local_feed.lookup(clean, resolved_type)
        if local_hit is not None:
            if self.db is not None:
                self.db.put_cached_ioc(local_hit, self.config.ioc_cache_ttl_seconds)
            return local_hit

        has_external_keys = any(
            [self.config.vt_api_key, self.config.abuseipdb_api_key, self.config.otx_api_key]
        )
        if not self.config.offline_enrich and has_external_keys:
            result = await self._query_external_providers(clean, resolved_type)
            if result is not None:
                if self.db is not None:
                    self.db.put_cached_ioc(result, self.config.ioc_cache_ttl_seconds)
                return result

        fallback = heuristic_fallback(clean, resolved_type)
        if self.db is not None:
            self.db.put_cached_ioc(fallback, self.config.ioc_cache_ttl_seconds)
        return fallback

    async def _query_external_providers(self, ioc: str, ioc_type: str) -> EnrichmentResult | None:
        owns_client = self.http_client is None
        client = self.http_client or httpx.AsyncClient()
        try:
            tasks = [
                query_virustotal(client, ioc, ioc_type, self.config.vt_api_key),
                query_abuseipdb(client, ioc, ioc_type, self.config.abuseipdb_api_key),
                query_otx(client, ioc, ioc_type, self.config.otx_api_key),
            ]
            raw_results = await asyncio.gather(*tasks, return_exceptions=True)
        finally:
            if owns_client:
                await client.aclose()

        hits = [r for r in raw_results if isinstance(r, dict)]
        if not hits:
            return None

        max_score = max(int(h.get("score", 0)) for h in hits)
        sources = [str(h["source"]) for h in hits]
        reputation = (
            "malicious" if max_score >= 70 else ("suspicious" if max_score >= 35 else "benign")
        )
        details = {h["source"]: h for h in hits}
        return EnrichmentResult(
            ioc=ioc,
            ioc_type=ioc_type,
            risk_score=max_score,
            reputation=reputation,
            sources=sources,
            tags=[reputation],
            summary=f"Aggregated score {max_score}/100 from {', '.join(sources)}.",
            details=details,
        )

    async def enrich_alert(self, alert: Alert, max_iocs: int = 8) -> Alert:
        """Enrich key IOCs associated with an alert and adjust risk score accordingly."""
        candidates: list[tuple[str, str]] = []
        if alert.src_ip:
            candidates.append((alert.src_ip, "ip"))
        for ip in alert.iocs.get("ips", []):
            if ip != alert.src_ip:
                candidates.append((ip, "ip"))
        for dom in alert.iocs.get("domains", []):
            candidates.append((dom, "domain"))
        for h_type in ("sha256", "sha1", "md5"):
            for hv in alert.iocs.get(h_type, []):
                candidates.append((hv, h_type))
        for url in alert.iocs.get("urls", []):
            candidates.append((url, "url"))

        seen: set[tuple[str, str]] = set()
        unique_candidates: list[tuple[str, str]] = []
        for item in candidates:
            if item not in seen:
                seen.add(item)
                unique_candidates.append(item)
        unique_candidates = unique_candidates[:max_iocs]

        if not unique_candidates:
            return alert

        results = await asyncio.gather(
            *(self.enrich_ioc(val, typ) for val, typ in unique_candidates)
        )
        alert.enrichments = [res.to_dict() for res in results]

        max_ti_score = max((res.risk_score for res in results), default=0)
        if max_ti_score >= 85:
            alert.risk_score = max(alert.risk_score, max_ti_score)
            if alert.severity in {Severity.LOW, Severity.MEDIUM}:
                alert.severity = Severity.HIGH
            if "ti_malicious" not in alert.tags:
                alert.tags.append("ti_malicious")
        elif max_ti_score >= 60:
            alert.risk_score = max(alert.risk_score, min(90, alert.risk_score + 15))
            if "ti_suspicious" not in alert.tags:
                alert.tags.append("ti_suspicious")

        return alert
