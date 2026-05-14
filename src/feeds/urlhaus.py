# IRIS - Threat Intelligence Correlator & Alert Engine
"""URLhaus API feed integration — malicious URL and host lookups."""

import logging
from .base import BaseFeed

logger = logging.getLogger(__name__)

URLHAUS_BASE = "https://urlhaus-api.abuse.ch/v1"


class URLhausFeed(BaseFeed):
    """URLhaus — malicious URL and host lookups. No API key required."""

    name = "urlhaus"
    supported_types = ["ip", "domain", "url", "hash"]

    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type in ("ip", "domain"):
            data = await self._post(f"{URLHAUS_BASE}/host/", data={"host": indicator})
            key = "urls"
        elif indicator_type == "url":
            data = await self._post(f"{URLHAUS_BASE}/url/", data={"url": indicator})
            key = None
        elif indicator_type == "hash":
            data = await self._post(f"{URLHAUS_BASE}/payload/", data={"md5_hash": indicator})
            key = None
        else:
            return {}

        if not data or data.get("query_status") == "no_results":
            return {}

        tags = []
        malicious = False

        if key:
            urls = data.get(key, []) or []
            malicious = len(urls) > 0
            for u in urls[:5]:
                t = u.get("threat")
                if t and t not in tags:
                    tags.append(t)
            confidence = min(len(urls) * 20, 100) if malicious else 0.0
        else:
            status = data.get("url_status") or data.get("file_type", "")
            malicious = status in ("online", "malware")
            tags = data.get("tags", []) or []
            confidence = 80.0 if malicious else 0.0

        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": malicious,
            "confidence": float(confidence),
            "tags": tags,
            "raw": data
        }
