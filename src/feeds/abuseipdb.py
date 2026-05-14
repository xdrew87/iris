# IRIS - Threat Intelligence Correlator & Alert Engine
"""AbuseIPDB API v2 feed integration."""

import logging
from .base import BaseFeed

logger = logging.getLogger(__name__)

ABUSEIPDB_BASE = "https://api.abuseipdb.com/api/v2"


class AbuseIPDBFeed(BaseFeed):
    """AbuseIPDB — IP abuse reports and confidence scores."""

    name = "abuseipdb"
    supported_types = ["ip"]

    def __init__(self, config: dict):
        super().__init__(config)
        self.api_key = config.get("api_key", "")

    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type != "ip":
            return {}
        if not self.api_key:
            logger.warning("[abuseipdb] No API key configured — skipping")
            return {}

        data = await self._get(
            f"{ABUSEIPDB_BASE}/check",
            params={"ipAddress": indicator, "maxAgeInDays": 90, "verbose": ""},
            headers={"Key": self.api_key, "Accept": "application/json"}
        )
        if not data:
            return {}

        d = data.get("data", {})
        confidence = float(d.get("abuseConfidenceScore", 0))
        categories = d.get("reports", [{}])
        tags = list({str(c) for r in categories for c in r.get("categories", [])})

        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": confidence >= 25,
            "confidence": confidence,
            "tags": tags,
            "raw": d
        }
