# IRIS - Threat Intelligence Correlator & Alert Engine
"""Abstract base class for all TI feed integrations."""

import asyncio
import logging
import time
from abc import ABC, abstractmethod
from typing import Optional

import aiohttp

logger = logging.getLogger(__name__)


class BaseFeed(ABC):
    """Base class for all threat intelligence feed integrations.

    Subclasses must implement `lookup(indicator)`.
    Provides rate limiting, retry logic, and session management.
    """

    name: str = "base"
    supported_types: list[str] = ["ip", "domain", "hash", "url"]

    def __init__(self, config: dict):
        """Initialize feed with config dict (from feeds.<name> section).

        Args:
            config: Feed-specific config dict containing api_key, rate_limit, etc.
        """
        self.config = config
        self.enabled = config.get("enabled", True)
        self.rate_limit = config.get("rate_limit", 10)   # requests per minute
        self._last_request_time: float = 0.0
        self._semaphore = asyncio.Semaphore(1)
        self._session: Optional[aiohttp.ClientSession] = None

    async def _get_session(self) -> aiohttp.ClientSession:
        """Return a shared aiohttp session, creating one if needed."""
        if self._session is None or self._session.closed:
            self._session = aiohttp.ClientSession(
                timeout=aiohttp.ClientTimeout(total=30),
                headers={"User-Agent": "IRIS-ThreatIntel/1.0"}
            )
        return self._session

    async def close(self) -> None:
        """Close the aiohttp session."""
        if self._session and not self._session.closed:
            await self._session.close()

    async def _rate_limit_wait(self) -> None:
        """Enforce rate limiting by sleeping if needed."""
        if self.rate_limit <= 0:
            return
        min_interval = 60.0 / self.rate_limit
        elapsed = time.monotonic() - self._last_request_time
        if elapsed < min_interval:
            await asyncio.sleep(min_interval - elapsed)
        self._last_request_time = time.monotonic()

    async def _get(self, url: str, params: dict = None, headers: dict = None) -> dict:
        """Perform a rate-limited GET request with retry logic.

        Args:
            url: Request URL.
            params: Query parameters.
            headers: Additional request headers.

        Returns:
            Parsed JSON response dict, or empty dict on failure.
        """
        async with self._semaphore:
            await self._rate_limit_wait()
            session = await self._get_session()
            for attempt in range(3):
                try:
                    async with session.get(url, params=params, headers=headers) as resp:
                        if resp.status == 200:
                            return await resp.json()
                        elif resp.status == 429:
                            wait = 60 * (attempt + 1)
                            logger.warning(f"[{self.name}] Rate limited — waiting {wait}s")
                            await asyncio.sleep(wait)
                        elif resp.status == 404:
                            return {}
                        else:
                            logger.warning(f"[{self.name}] HTTP {resp.status} for {url}")
                            return {}
                except aiohttp.ClientError as e:
                    logger.error(f"[{self.name}] Request error (attempt {attempt+1}): {e}")
                    await asyncio.sleep(2 ** attempt)
            return {}

    async def _post(self, url: str, data: dict = None, headers: dict = None) -> dict:
        """Perform a rate-limited POST request.

        Args:
            url: Request URL.
            data: POST body dict.
            headers: Additional request headers.

        Returns:
            Parsed JSON response dict, or empty dict on failure.
        """
        async with self._semaphore:
            await self._rate_limit_wait()
            session = await self._get_session()
            try:
                async with session.post(url, json=data, headers=headers) as resp:
                    if resp.status in (200, 201):
                        return await resp.json()
                    logger.warning(f"[{self.name}] POST HTTP {resp.status}")
                    return {}
            except aiohttp.ClientError as e:
                logger.error(f"[{self.name}] POST error: {e}")
                return {}

    def supports(self, indicator_type: str) -> bool:
        """Return True if this feed supports the given indicator type."""
        return indicator_type in self.supported_types

    @abstractmethod
    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        """Query the feed for an indicator.

        Args:
            indicator: The value to look up (IP, domain, hash, URL).
            indicator_type: One of 'ip', 'domain', 'hash', 'url'.

        Returns:
            Normalized result dict with at minimum:
            {
                "feed": str,
                "indicator": str,
                "malicious": bool,
                "confidence": float,  # 0.0 - 100.0
                "tags": list[str],
                "raw": dict
            }
        """
        pass
