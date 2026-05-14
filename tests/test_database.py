# IRIS - Threat Intelligence Correlator & Alert Engine
"""Tests for database models using in-memory SQLite."""

import sys, os
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "src"))

import pytest
from core.database import init_db, get_db, Indicator, Alert, WatchTarget, FeedStatus


@pytest.fixture(autouse=True)
def setup_db():
    init_db({"database": {"type": "sqlite", "sqlite_path": ":memory:"}})


def test_create_indicator():
    db = get_db()
    ind = Indicator(type="ip", value="1.2.3.4", confidence=75.0, sources='["virustotal"]')
    db.add(ind)
    db.commit()
    found = db.query(Indicator).filter_by(value="1.2.3.4").first()
    assert found is not None
    assert found.confidence == 75.0
    db.close()


def test_indicator_sources_json():
    db = get_db()
    import json
    ind = Indicator(type="domain", value="evil.com", sources=json.dumps(["virustotal", "abuseipdb"]))
    db.add(ind)
    db.commit()
    found = db.query(Indicator).filter_by(value="evil.com").first()
    assert "virustotal" in found.get_sources()
    db.close()


def test_create_alert():
    db = get_db()
    alert = Alert(alert_type="high_confidence", message="Test alert", sources='["virustotal"]')
    db.add(alert)
    db.commit()
    found = db.query(Alert).first()
    assert found is not None
    assert found.acknowledged is False
    db.close()


def test_create_watch_target():
    db = get_db()
    wt = WatchTarget(value="5.5.5.5", type="ip", label="Test Server")
    db.add(wt)
    db.commit()
    found = db.query(WatchTarget).filter_by(value="5.5.5.5").first()
    assert found is not None
    assert found.label == "Test Server"
    db.close()


def test_feed_status():
    db = get_db()
    fs = FeedStatus(name="virustotal", status="ok", results_count=42)
    db.add(fs)
    db.commit()
    found = db.query(FeedStatus).filter_by(name="virustotal").first()
    assert found.status == "ok"
    assert found.results_count == 42
    db.close()
