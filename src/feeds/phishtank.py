# IRIS - Threat Intelligence Correlator & Alert Engine
"""Phishtank feed integration — phishing URL lookups."""

import logging
from .base import BaseFeed

logger = logging.getLogger(__name__)

PHISHTANK_API = "https://checkurl.phishtank.com/checkurl/"


class PhishtankFeed(BaseFeed):
    """Phishtank — phishing URL detection."""

    name = "phishtank"
    supported_types = ["url", "domain"]

    def __init__(self, config: dict):
        super().__init__(config)
        self.api_key = config.get("api_key", "")

    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type not in ("url", "domain"):
            return {}

        query_url = indicator if indicator_type == "url" else f"http://{indicator}/"

        payload = {"url": query_url, "format": "json"}
        if self.api_key:
            payload["app_key"] = self.api_key

        data = await self._post(PHISHTANK_API, data=payload,
                                headers={"Content-Type": "application/x-www-form-urlencoded"})
        if not data:
            return {}

        result = data.get("results", {})
        is_phish = result.get("in_database", False) and result.get("valid", False)

        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": is_phish,
            "confidence": 90.0 if is_phish else 0.0,
            "tags": ["phishing"] if is_phish else [],
            "raw": result
        }
