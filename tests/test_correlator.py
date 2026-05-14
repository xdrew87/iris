# IRIS - Threat Intelligence Correlator & Alert Engine
"""Tests for the correlation engine."""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from core.correlator import Correlator, _asn_from_raw, _registrant_from_raw


def make_result(indicator, feed, asn=None, org=None, malicious=False, confidence=0.0):
    raw = {}
    if asn:
        raw["asn"] = asn
    if org:
        raw["org"] = org
    return {
        "feed": feed,
        "indicator": indicator,
        "malicious": malicious,
        "confidence": confidence,
        "tags": [],
        "raw": raw
    }


def test_asn_extraction():
    raw = {"asn": "AS12345"}
    assert _asn_from_raw(raw) == "AS12345"


def test_registrant_extraction():
    raw = {"org": "Evil Corp"}
    assert _registrant_from_raw(raw) == "evil corp"


def test_no_correlation_different_asn():
    config = {"monitoring": {"confidence_threshold": 50}}
    corr = Correlator(config)
    results = [
        make_result("1.2.3.4", "virustotal", asn="AS111"),
        make_result("5.6.7.8", "virustotal", asn="AS999"),
    ]
    correlations = corr.correlate(results)
    asn_corrs = [c for c in correlations if c["type"] == "shared_asn"]
    assert len(asn_corrs) == 0


def test_shared_asn_correlation():
    config = {"monitoring": {"confidence_threshold": 50}}
    corr = Correlator(config)
    results = [
        make_result("1.2.3.4", "virustotal", asn="AS12345"),
        make_result("5.6.7.8", "virustotal", asn="AS12345"),
    ]
    correlations = corr.correlate(results)
    asn_corrs = [c for c in correlations if c["type"] == "shared_asn"]
    assert len(asn_corrs) == 1
    assert asn_corrs[0]["strength"] == 0.7


def test_shared_registrant_correlation():
    config = {"monitoring": {"confidence_threshold": 50}}
    corr = Correlator(config)
    results = [
        make_result("evil.com", "virustotal", org="Evil Hosting Ltd"),
        make_result("malware.net", "abuseipdb", org="Evil Hosting Ltd"),
    ]
    correlations = corr.correlate(results)
    reg_corrs = [c for c in correlations if c["type"] == "shared_registrant"]
    assert len(reg_corrs) == 1


def test_single_indicator_no_correlation():
    config = {"monitoring": {"confidence_threshold": 50}}
    corr = Correlator(config)
    results = [make_result("1.2.3.4", "virustotal", asn="AS111")]
    correlations = corr.correlate(results)
    assert correlations == []
