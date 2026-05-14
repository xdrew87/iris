# IRIS - Threat Intelligence Correlator & Alert Engine
"""Background monitoring daemon — continuously checks watched targets."""

import asyncio
import logging
from datetime import datetime

from core.database import get_db, WatchTarget
from core.aggregator import Aggregator
from core.correlator import Correlator
from alerting.notifier import Notifier

logger = logging.getLogger(__name__)


class Monitor:
    """Continuously monitors a list of watch targets at a configured interval."""

    def __init__(self, config: dict):
        """Initialize monitor with app config.

        Args:
            config: Full IRIS config dict.
        """
        self.config = config
        self.interval = config.get("monitoring", {}).get("interval", 3600)
        self.aggregator = Aggregator(config)
        self.correlator = Correlator(config)
        self.notifier = Notifier(config)
        self._running = False

    def _get_targets(self) -> list[WatchTarget]:
        """Fetch all watch targets from the database."""
        db = get_db()
        targets = db.query(WatchTarget).all()
        db.close()
        return targets

    def _update_last_checked(self, target_id: int) -> None:
        """Update the last_checked timestamp for a watch target."""
        db = get_db()
        t = db.query(WatchTarget).filter_by(id=target_id).first()
        if t:
            t.last_checked = datetime.utcnow()
            db.commit()
        db.close()

    async def _check_target(self, target: WatchTarget) -> None:
        """Run all feeds against a single target and alert if needed."""
        logger.info(f"[monitor] Checking: {target.value} ({target.type})")
        results = await self.aggregator.scan(target.value, target.type)
        correlations = self.correlator.correlate(results)
        await self.notifier.notify(target.value, results, correlations)
        self._update_last_checked(target.id)

    async def run_once(self) -> None:
        """Run a single check pass across all watch targets."""
        targets = self._get_targets()
        if not targets:
            logger.info("[monitor] No watch targets configured.")
            return
        logger.info(f"[monitor] Checking {len(targets)} target(s)...")
        await asyncio.gather(*[self._check_target(t) for t in targets])

    async def run(self) -> None:
        """Run the monitor loop continuously until stopped."""
        self._running = True
        logger.info(f"[monitor] Starting — interval: {self.interval}s")
        while self._running:
            await self.run_once()
            await asyncio.sleep(self.interval)

    def stop(self) -> None:
        """Stop the monitoring loop."""
        self._running = False
        logger.info("[monitor] Stopped.")
