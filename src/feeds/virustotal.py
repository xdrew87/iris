# IRIS - Threat Intelligence Correlator & Alert Engine
"""VirusTotal API v3 feed integration."""

import logging
from .base import BaseFeed

logger = logging.getLogger(__name__)

VT_BASE = "https://www.virustotal.com/api/v3"


class VirusTotalFeed(BaseFeed):
    """VirusTotal API v3 — IP, domain, and file hash reputation."""

    name = "virustotal"
    supported_types = ["ip", "domain", "hash"]

    def __init__(self, config: dict):
        super().__init__(config)
        self.api_key = config.get("api_key", "")

    def _headers(self) -> dict:
        return {"x-apikey": self.api_key}

    def _parse_stats(self, stats: dict) -> tuple[bool, float]:
        """Return (malicious, confidence) from VT analysis stats."""
        malicious = stats.get("malicious", 0)
        suspicious = stats.get("suspicious", 0)
        total = sum(stats.values()) or 1
        confidence = ((malicious + suspicious) / total) * 100
        return malicious > 0, round(confidence, 2)

    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        if not self.api_key:
            logger.warning("[virustotal] No API key configured — skipping")
            return {}

        if indicator_type == "ip":
            url = f"{VT_BASE}/ip_addresses/{indicator}"
        elif indicator_type == "domain":
            url = f"{VT_BASE}/domains/{indicator}"
        elif indicator_type == "hash":
            url = f"{VT_BASE}/files/{indicator}"
        else:
            return {}

        data = await self._get(url, headers=self._headers())
        if not data:
            return {}

        attrs = data.get("data", {}).get("attributes", {})
        stats = attrs.get("last_analysis_stats", {})
        malicious, confidence = self._parse_stats(stats)

        tags = []
        for engine, result in attrs.get("last_analysis_results", {}).items():
            if result.get("category") in ("malicious", "suspicious"):
                cat = result.get("result") or result.get("category")
                if cat and cat not in tags:
                    tags.append(cat)

        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": malicious,
            "confidence": confidence,
            "tags": tags[:10],
            "raw": attrs
        }
