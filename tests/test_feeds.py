# IRIS - Threat Intelligence Correlator & Alert Engine
"""Tests for feed wrappers using mocked HTTP responses."""

import asyncio
import pytest
from unittest.mock import AsyncMock, patch, MagicMock

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

from feeds.virustotal import VirusTotalFeed
from feeds.abuseipdb import AbuseIPDBFeed
from feeds.tor import TorFeed


@pytest.fixture
def vt_feed():
    return VirusTotalFeed({"api_key": "testkey", "enabled": True, "rate_limit": 4})

@pytest.fixture
def abuse_feed():
    return AbuseIPDBFeed({"api_key": "testkey", "enabled": True, "rate_limit": 60})

@pytest.fixture
def tor_feed():
    return TorFeed({"enabled": True, "rate_limit": 1})


@pytest.mark.asyncio
async def test_virustotal_ip_malicious(vt_feed):
    mock_response = {
        "data": {
            "attributes": {
                "last_analysis_stats": {"malicious": 10, "suspicious": 2, "undetected": 50, "harmless": 0},
                "last_analysis_results": {
                    "Engine1": {"category": "malicious", "result": "C2"},
                }
            }
        }
    }
    with patch.object(vt_feed, "_get", new=AsyncMock(return_value=mock_response)):
        result = await vt_feed.lookup("1.2.3.4", "ip")
    assert result["malicious"] is True
    assert result["confidence"] > 0
    assert result["feed"] == "virustotal"


@pytest.mark.asyncio
async def test_virustotal_no_api_key():
    feed = VirusTotalFeed({"api_key": "", "enabled": True, "rate_limit": 4})
    result = await feed.lookup("1.2.3.4", "ip")
    assert result == {}


@pytest.mark.asyncio
async def test_abuseipdb_malicious(abuse_feed):
    mock_response = {
        "data": {
            "abuseConfidenceScore": 87,
            "reports": [{"categories": [18, 14]}]
        }
    }
    with patch.object(abuse_feed, "_get", new=AsyncMock(return_value=mock_response)):
        result = await abuse_feed.lookup("1.2.3.4", "ip")
    assert result["malicious"] is True
    assert result["confidence"] == 87.0


@pytest.mark.asyncio
async def test_abuseipdb_wrong_type(abuse_feed):
    result = await abuse_feed.lookup("evil.com", "domain")
    assert result == {}


@pytest.mark.asyncio
async def test_tor_exit_node_detected(tor_feed):
    tor_feed._exit_nodes = {"1.2.3.4", "5.6.7.8"}
    tor_feed._loaded = True
    result = await tor_feed.lookup("1.2.3.4", "ip")
    assert result["malicious"] is True
    assert "tor-exit-node" in result["tags"]


@pytest.mark.asyncio
async def test_tor_clean_ip(tor_feed):
    tor_feed._exit_nodes = {"5.6.7.8"}
    tor_feed._loaded = True
    result = await tor_feed.lookup("9.9.9.9", "ip")
    assert result["malicious"] is False
