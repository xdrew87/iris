# IRIS - Threat Intelligence Correlator & Alert Engine
"""Flask API backend for the optional web dashboard."""

import json
import sys
import argparse
from datetime import datetime

from pathlib import Path
from flask import Flask, jsonify, request, send_file
from flask_cors import CORS

sys.path.insert(0, str(__import__("pathlib").Path(__file__).resolve().parents[2] / "src"))

from core.config import load_config
from core.database import init_db, get_db, Indicator, Alert, FeedStatus, ScanResult, Correlation

app = Flask(__name__)
CORS(app)

FRONTEND = Path(__file__).resolve().parent.parent / "frontend" / "index.html"


@app.route("/")
def index():
    """Serve the IRIS web dashboard."""
    return send_file(str(FRONTEND))

config = load_config()
init_db(config)


@app.route("/api/feeds/status")
def feed_status():
    db = get_db()
    feeds = db.query(FeedStatus).all()
    db.close()
    return jsonify([{
        "name": f.name,
        "status": f.status,
        "last_checked": str(f.last_checked) if f.last_checked else None,
        "results_count": f.results_count,
        "error": f.error_message
    } for f in feeds])


@app.route("/api/alerts")
def get_alerts():
    db = get_db()
    alerts = db.query(Alert).order_by(Alert.created_at.desc()).limit(100).all()
    db.close()
    return jsonify([{
        "id": a.id,
        "type": a.alert_type,
        "message": a.message,
        "sources": a.get_sources(),
        "acknowledged": a.acknowledged,
        "created_at": str(a.created_at)
    } for a in alerts])


@app.route("/api/alerts/<int:alert_id>/ack", methods=["POST"])
def ack_alert(alert_id: int):
    db = get_db()
    alert = db.query(Alert).filter_by(id=alert_id).first()
    if alert:
        alert.acknowledged = True
        db.commit()
    db.close()
    return jsonify({"ok": True})


@app.route("/api/indicators")
def get_indicators():
    db = get_db()
    indicators = db.query(Indicator).order_by(Indicator.last_seen.desc()).limit(200).all()
    db.close()
    return jsonify([{
        "id": i.id,
        "type": i.type,
        "value": i.value,
        "confidence": i.confidence,
        "sources": i.get_sources(),
        "tags": i.get_tags(),
        "first_seen": str(i.first_seen),
        "last_seen": str(i.last_seen)
    } for i in indicators])


@app.route("/api/correlations")
def get_correlations():
    db = get_db()
    corrs = db.query(Correlation).order_by(Correlation.created_at.desc()).limit(100).all()
    indicators = {i.id: i.value for i in db.query(Indicator).all()}
    db.close()
    return jsonify([{
        "id": c.id,
        "indicator1": indicators.get(c.indicator1_id, "?"),
        "indicator2": indicators.get(c.indicator2_id, "?"),
        "type": c.correlation_type,
        "strength": c.strength,
        "created_at": str(c.created_at)
    } for c in corrs])


@app.route("/api/stats")
def stats():
    db = get_db()
    indicator_count = db.query(Indicator).count()
    alert_count = db.query(Alert).count()
    unacked = db.query(Alert).filter_by(acknowledged=False).count()
    correlation_count = db.query(Correlation).count()
    db.close()
    return jsonify({
        "indicators": indicator_count,
        "alerts": alert_count,
        "unacknowledged_alerts": unacked,
        "correlations": correlation_count
    })


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8080)
    args = parser.parse_args()
    print(f"[IRIS Dashboard] Running on http://localhost:{args.port}")
    app.run(host="0.0.0.0", port=args.port, debug=False)
