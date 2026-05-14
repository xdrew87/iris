# IRIS - Threat Intelligence Correlator & Alert Engine
"""Censys API v2 feed integration — certificate and host intelligence."""

import logging
import base64
from .base import BaseFeed

logger = logging.getLogger(__name__)

CENSYS_BASE = "https://search.censys.io/api/v2"


class CensysFeed(BaseFeed):
    """Censys — certificate intelligence and host exposure data."""

    name = "censys"
    supported_types = ["ip", "domain"]

    def __init__(self, config: dict):
        super().__init__(config)
        self.api_id = config.get("api_id", "")
        self.api_secret = config.get("api_secret", "")

    def _auth_header(self) -> dict:
        creds = base64.b64encode(f"{self.api_id}:{self.api_secret}".encode()).decode()
        return {"Authorization": f"Basic {creds}"}

    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        if not self.api_id or not self.api_secret:
            logger.warning("[censys] API credentials not configured — skipping")
            return {}

        if indicator_type == "ip":
            data = await self._get(
                f"{CENSYS_BASE}/hosts/{indicator}",
                headers=self._auth_header()
            )
            if not data:
                return {}
            result = data.get("result", {})
            services = result.get("services", [])
            ports = [s.get("port") for s in services if s.get("port")]
            tags = [s.get("service_name", "") for s in services if s.get("service_name")]

            return {
                "feed": self.name,
                "indicator": indicator,
                "malicious": False,
                "confidence": 0.0,
                "tags": list(set(tags)),
                "ports": ports,
                "raw": result
            }

        elif indicator_type == "domain":
            data = await self._get(
                f"{CENSYS_BASE}/certificates",
                params={"q": indicator, "per_page": 5},
                headers=self._auth_header()
            )
            if not data:
                return {}
            hits = data.get("result", {}).get("hits", [])
            names = []
            for h in hits:
                names.extend(h.get("parsed", {}).get("names", []))

            return {
                "feed": self.name,
                "indicator": indicator,
                "malicious": False,
                "confidence": 0.0,
                "tags": list(set(names))[:20],
                "raw": {"cert_count": len(hits)}
            }

        return {}
