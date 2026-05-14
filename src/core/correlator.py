# IRIS - Threat Intelligence Correlator & Alert Engine
"""Correlation engine — detects relationships between indicators across feeds."""

import logging
from itertools import combinations
from typing import Optional

from core.database import get_db, Indicator, Correlation

logger = logging.getLogger(__name__)


def _asn_from_raw(raw: dict) -> Optional[str]:
    """Extract ASN from a feed result raw dict."""
    for key in ("asn", "as_num", "autonomous_system_number", "asn_id"):
        val = raw.get(key)
        if val:
            return str(val)
    # Shodan nests it
    asn = raw.get("asn", raw.get("ip_str", {}) if isinstance(raw.get("ip_str"), dict) else None)
    return str(asn) if asn else None


def _registrant_from_raw(raw: dict) -> Optional[str]:
    """Extract registrant/org from a feed result raw dict."""
    for key in ("org", "isp", "organisation", "registrant_org", "network", "owner"):
        val = raw.get(key)
        if val:
            return str(val).lower()
    return None


class Correlator:
    """Cross-feed correlation engine.

    Detects shared infrastructure (ASN, registrant) between indicators
    and assigns a confidence-weighted strength score.
    """

    def __init__(self, config: dict):
        """Initialize correlator with app config dict."""
        self.config = config
        self.threshold = config.get("monitoring", {}).get("confidence_threshold", 50)

    def correlate(self, results: list[dict]) -> list[dict]:
        """Find correlations within a set of feed results for multiple indicators.

        Args:
            results: List of feed result dicts (each must include 'indicator' key).

        Returns:
            List of correlation dicts describing detected relationships.
        """
        correlations = []

        # Group results by indicator
        by_indicator: dict[str, list[dict]] = {}
        for r in results:
            ind = r.get("indicator", "")
            by_indicator.setdefault(ind, []).append(r)

        # Extract metadata per indicator
        metadata: dict[str, dict] = {}
        for indicator, ind_results in by_indicator.items():
            asns = set()
            registrants = set()
            for r in ind_results:
                asn = _asn_from_raw(r.get("raw", {}))
                reg = _registrant_from_raw(r.get("raw", {}))
                if asn:
                    asns.add(asn)
                if reg:
                    registrants.add(reg)
            metadata[indicator] = {"asns": asns, "registrants": registrants}

        # Compare all pairs
        indicators = list(metadata.keys())
        for ind1, ind2 in combinations(indicators, 2):
            m1, m2 = metadata[ind1], metadata[ind2]

            shared_asn = m1["asns"] & m2["asns"]
            shared_reg = m1["registrants"] & m2["registrants"]

            if shared_asn:
                corr = {
                    "indicator1": ind1,
                    "indicator2": ind2,
                    "type": "shared_asn",
                    "detail": list(shared_asn),
                    "strength": 0.7
                }
                correlations.append(corr)
                self._save_correlation(ind1, ind2, "asn", 0.7)

            if shared_reg:
                corr = {
                    "indicator1": ind1,
                    "indicator2": ind2,
                    "type": "shared_registrant",
                    "detail": list(shared_reg),
                    "strength": 0.6
                }
                correlations.append(corr)
                self._save_correlation(ind1, ind2, "registrant", 0.6)

        return correlations

    def _save_correlation(self, val1: str, val2: str, corr_type: str, strength: float) -> None:
        """Persist a correlation to the database."""
        try:
            db = get_db()
            ind1 = db.query(Indicator).filter_by(value=val1).first()
            ind2 = db.query(Indicator).filter_by(value=val2).first()
            if ind1 and ind2:
                existing = db.query(Correlation).filter_by(
                    indicator1_id=ind1.id,
                    indicator2_id=ind2.id,
                    correlation_type=corr_type
                ).first()
                if not existing:
                    c = Correlation(
                        indicator1_id=ind1.id,
                        indicator2_id=ind2.id,
                        correlation_type=corr_type,
                        strength=strength
                    )
                    db.add(c)
                    db.commit()
            db.close()
        except Exception as e:
            logger.error(f"Failed to save correlation: {e}")
