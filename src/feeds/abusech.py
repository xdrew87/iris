# IRIS - Threat Intelligence Correlator & Alert Engine
"""abuse.ch feed integrations: MalwareBazaar, Feodo Tracker, ThreatFox."""

import logging
from .base import BaseFeed

logger = logging.getLogger(__name__)

BAZAAR_API   = "https://mb-api.abuse.ch/api/v1/"
FEODO_API    = "https://feodotracker.abuse.ch/api/v1/"
THREATFOX_API = "https://threatfox-api.abuse.ch/api/v1/"


class AbuseCHFeed(BaseFeed):
    """abuse.ch — MalwareBazaar (hashes), Feodo Tracker (C2 IPs), ThreatFox (IOCs)."""

    name = "abusech"
    supported_types = ["ip", "domain", "hash", "url"]

    async def _bazaar_lookup(self, indicator: str) -> dict:
        """Query MalwareBazaar for a file hash."""
        data = await self._post(BAZAAR_API, data={"query": "get_info", "hash": indicator})
        if not data or data.get("query_status") != "hash_found":
            return {}
        entry = (data.get("data") or [{}])[0]
        tags = entry.get("tags") or []
        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": True,
            "confidence": 95.0,
            "tags": tags,
            "raw": entry
        }

    async def _feodo_lookup(self, indicator: str) -> dict:
        """Query Feodo Tracker for a C2 IP."""
        data = await self._post(FEODO_API, data={"query": "lookup", "ip_address": indicator})
        if not data:
            return {}
        listed = data.get("listed", False)
        malware = data.get("malware", "")
        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": listed,
            "confidence": 95.0 if listed else 0.0,
            "tags": [malware] if malware else [],
            "raw": data
        }

    async def _threatfox_lookup(self, indicator: str, indicator_type: str) -> dict:
        """Query ThreatFox for IOCs."""
        ioc_type = {"ip": "ip:port", "domain": "domain", "url": "url", "hash": "md5_hash"}.get(indicator_type, "")
        if not ioc_type:
            return {}
        data = await self._post(THREATFOX_API, data={"query": "search_ioc", "search_term": indicator})
        if not data or data.get("query_status") != "ok":
            return {}
        results = data.get("data") or []
        tags = list({r.get("malware", "") for r in results if r.get("malware")})
        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": len(results) > 0,
            "confidence": min(len(results) * 25, 100) if results else 0.0,
            "tags": tags,
            "raw": {"results": results[:5]}
        }

    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type == "hash":
            return await self._bazaar_lookup(indicator)
        elif indicator_type == "ip":
            feodo = await self._feodo_lookup(indicator)
            tfox = await self._threatfox_lookup(indicator, indicator_type)
            if feodo.get("malicious") or tfox.get("malicious"):
                merged = feodo if feodo.get("malicious") else tfox
                merged["tags"] = list(set((feodo.get("tags") or []) + (tfox.get("tags") or [])))
                return merged
            return feodo or tfox
        else:
            return await self._threatfox_lookup(indicator, indicator_type)
