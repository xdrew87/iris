# IRIS - Threat Intelligence Correlator & Alert Engine
"""Async feed aggregator — runs all enabled feeds in parallel for a given indicator."""

import asyncio
import json
import logging
from datetime import datetime
from typing import Optional

from core.database import get_db, Indicator, ScanResult, FeedStatus
from feeds import (
    VirusTotalFeed, AbuseIPDBFeed, URLhausFeed, ShodanFeed,
    AbuseCHFeed, PhishtankFeed, TorFeed, CensysFeed
)

logger = logging.getLogger(__name__)

FEED_CLASSES = {
    "virustotal": VirusTotalFeed,
    "abuseipdb":  AbuseIPDBFeed,
    "urlhaus":    URLhausFeed,
    "shodan":     ShodanFeed,
    "abusech":    AbuseCHFeed,
    "phishtank":  PhishtankFeed,
    "tor":        TorFeed,
    "censys":     CensysFeed,
}


class Aggregator:
    """Orchestrates parallel lookups across all enabled TI feeds."""

    def __init__(self, config: dict):
        """Initialize aggregator with app config dict.

        Args:
            config: Full IRIS config dict (from config.yaml + env vars).
        """
        self.config = config
        self.feeds: dict = {}
        self._init_feeds()

    def _init_feeds(self) -> None:
        """Instantiate all enabled feed objects from config."""
        feeds_cfg = self.config.get("feeds", {})
        for feed_name, feed_class in FEED_CLASSES.items():
            feed_cfg = feeds_cfg.get(feed_name, {})
            if feed_cfg.get("enabled", True):
                self.feeds[feed_name] = feed_class(feed_cfg)
                logger.debug(f"Feed loaded: {feed_name}")
            else:
                logger.debug(f"Feed disabled: {feed_name}")

    async def scan(self, indicator: str, indicator_type: str, save: bool = True) -> list[dict]:
        """Query all enabled, compatible feeds for an indicator.

        Args:
            indicator: The value to look up.
            indicator_type: 'ip', 'domain', 'hash', or 'url'.
            save: Whether to persist results to the database.

        Returns:
            List of result dicts from each feed.
        """
        tasks = []
        feed_names = []

        for name, feed in self.feeds.items():
            if feed.supports(indicator_type):
                tasks.append(feed.lookup(indicator, indicator_type))
                feed_names.append(name)

        if not tasks:
            logger.warning(f"No feeds support indicator type '{indicator_type}'")
            return []

        raw_results = await asyncio.gather(*tasks, return_exceptions=True)

        results = []
        for name, result in zip(feed_names, raw_results):
            if isinstance(result, Exception):
                logger.error(f"[{name}] Exception during lookup: {result}")
                self._update_feed_status(name, "error", str(result))
                continue
            if result:
                results.append(result)
                self._update_feed_status(name, "ok", "")

        if save and results:
            self._save_results(indicator, indicator_type, results)

        return results

    def _update_feed_status(self, feed_name: str, status: str, error: str) -> None:
        """Persist feed health status to the database."""
        try:
            db = get_db()
            fs = db.query(FeedStatus).filter_by(name=feed_name).first()
            if not fs:
                fs = FeedStatus(name=feed_name)
                db.add(fs)
            fs.last_checked = datetime.utcnow()
            fs.status = status
            fs.error_message = error
            fs.results_count = (fs.results_count or 0) + 1
            db.commit()
            db.close()
        except Exception as e:
            logger.error(f"Failed to update feed status: {e}")

    def _save_results(self, indicator: str, indicator_type: str, results: list[dict]) -> None:
        """Save scan results and update indicator record in DB."""
        try:
            db = get_db()
            ind = db.query(Indicator).filter_by(value=indicator).first()
            if not ind:
                ind = Indicator(type=indicator_type, value=indicator)
                db.add(ind)
                db.flush()

            sources = set(ind.get_sources())
            all_confidences = []

            for result in results:
                sources.add(result.get("feed", ""))
                all_confidences.append(result.get("confidence", 0))

                sr = ScanResult(
                    indicator_id=ind.id,
                    feed_name=result.get("feed", ""),
                    raw_result=json.dumps(result.get("raw", {})),
                )
                db.add(sr)

            ind.sources = json.dumps(list(sources))
            ind.confidence = round(sum(all_confidences) / len(all_confidences), 2) if all_confidences else 0
            ind.last_seen = datetime.utcnow()
            ind.tags = json.dumps(list({t for r in results for t in r.get("tags", [])}))

            db.commit()
            db.close()
        except Exception as e:
            logger.error(f"Failed to save results: {e}")

    async def close(self) -> None:
        """Close all feed HTTP sessions."""
        for feed in self.feeds.values():
            await feed.close()
