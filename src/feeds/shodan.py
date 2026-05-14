# IRIS - Threat Intelligence Correlator & Alert Engine
"""Shodan API feed integration — exposed services and CVE detection."""

import logging
from .base import BaseFeed

logger = logging.getLogger(__name__)

SHODAN_BASE = "https://api.shodan.io"


class ShodanFeed(BaseFeed):
    """Shodan — exposed services, open ports, and CVE data for IPs."""

    name = "shodan"
    supported_types = ["ip"]

    def __init__(self, config: dict):
        super().__init__(config)
        self.api_key = config.get("api_key", "")

    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type != "ip":
            return {}
        if not self.api_key:
            logger.warning("[shodan] No API key configured — skipping")
            return {}

        data = await self._get(
            f"{SHODAN_BASE}/shodan/host/{indicator}",
            params={"key": self.api_key}
        )
        if not data:
            return {}

        cves = []
        for item in data.get("data", []):
            for cve in item.get("vulns", {}).keys():
                if cve not in cves:
                    cves.append(cve)

        ports = data.get("ports", [])
        tags = data.get("tags", []) + cves
        malicious = len(cves) > 0
        confidence = min(len(cves) * 15, 100) if malicious else 10.0

        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": malicious,
            "confidence": float(confidence),
            "tags": tags,
            "ports": ports,
            "cves": cves,
            "raw": {k: v for k, v in data.items() if k != "data"}
        }
