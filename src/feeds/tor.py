# IRIS - Threat Intelligence Correlator & Alert Engine
"""Tor exit node feed — checks if an IP is a known Tor exit node."""

import logging
import aiohttp
from .base import BaseFeed

logger = logging.getLogger(__name__)

TOR_EXIT_LIST_URL = "https://check.torproject.org/torbulkexitlist"


class TorFeed(BaseFeed):
    """Tor exit node detection using the Tor Project's bulk exit list."""

    name = "tor"
    supported_types = ["ip"]

    def __init__(self, config: dict):
        super().__init__(config)
        self._exit_nodes: set[str] = set()
        self._loaded = False

    async def _load_exit_nodes(self) -> None:
        """Fetch and cache the current list of Tor exit nodes."""
        session = await self._get_session()
        try:
            async with session.get(TOR_EXIT_LIST_URL) as resp:
                if resp.status == 200:
                    text = await resp.text()
                    self._exit_nodes = {
                        line.strip() for line in text.splitlines()
                        if line.strip() and not line.startswith("#")
                    }
                    self._loaded = True
                    logger.info(f"[tor] Loaded {len(self._exit_nodes)} Tor exit nodes")
        except aiohttp.ClientError as e:
            logger.error(f"[tor] Failed to fetch exit list: {e}")

    async def lookup(self, indicator: str, indicator_type: str) -> dict:
        if indicator_type != "ip":
            return {}
        if not self._loaded:
            await self._load_exit_nodes()

        is_tor = indicator in self._exit_nodes

        return {
            "feed": self.name,
            "indicator": indicator,
            "malicious": is_tor,
            "confidence": 100.0 if is_tor else 0.0,
            "tags": ["tor-exit-node"] if is_tor else [],
            "raw": {"is_tor_exit": is_tor}
        }
