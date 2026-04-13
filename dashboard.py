#!/usr/bin/env python3
"""
NetGuardian Web Dashboard
Displays network security monitoring data from the SQLite database.
"""

import sqlite3
import json
import os
from datetime import datetime, timedelta
from pathlib import Path
from flask import Flask, jsonify, send_from_directory, request

app = Flask(__name__)
DB_PATH = Path(__file__).parent / "data" / "netguard.db"
PORT = int(os.environ.get("NETGUARD_DASH_PORT", "8085"))


def get_db():
    conn = sqlite3.connect(str(DB_PATH))
    conn.row_factory = sqlite3.Row
    return conn


@app.route("/")
def index():
    return send_from_directory(Path(__file__).parent / "web", "index.html")


@app.route("/static/<path:filename>")
def static_files(filename):
    return send_from_directory(Path(__file__).parent / "web", filename)


@app.route("/api/summary")
def summary():
    conn = get_db()
    c = conn.cursor()

    c.execute("SELECT COUNT(*) FROM devices")
    total_devices = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM devices WHERE known = 1")
    known_devices = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM devices WHERE known = 0")
    unknown_devices = c.fetchone()[0]

    cutoff = (datetime.now() - timedelta(minutes=10)).isoformat()
    c.execute("SELECT COUNT(*) FROM devices WHERE last_seen > ?", (cutoff,))
    active_devices = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE acknowledged = 0")
    unacked_alerts = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM alerts WHERE severity = 'critical' AND acknowledged = 0")
    critical_alerts = c.fetchone()[0]

    c.execute("SELECT COUNT(*) FROM scans")
    total_scans = c.fetchone()[0]

    c.execute("SELECT timestamp FROM scans ORDER BY id DESC LIMIT 1")
    row = c.fetchone()
    last_scan = row["timestamp"] if row else None

    c.execute("SELECT COUNT(DISTINCT mac) FROM open_ports")
    devices_with_ports = c.fetchone()[0]

    conn.close()
    return jsonify({
        "total_devices": total_devices,
        "known_devices": known_devices,
        "unknown_devices": unknown_devices,
        "active_devices": active_devices,
        "unacked_alerts": unacked_alerts,
        "critical_alerts": critical_alerts,
        "total_scans": total_scans,
        "last_scan": last_scan,
        "devices_with_open_ports": devices_with_ports
    })


@app.route("/api/devices")
def devices():
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM devices ORDER BY last_seen DESC")
    rows = [dict(r) for r in c.fetchall()]

    # Attach open ports
    for device in rows:
        c.execute("SELECT port, service, last_seen FROM open_ports WHERE mac = ?", (device["mac"],))
        device["open_ports"] = [dict(r) for r in c.fetchall()]

    conn.close()
    return jsonify(rows)


@app.route("/api/alerts")
def alerts():
    limit = request.args.get("limit", 50, type=int)
    severity = request.args.get("severity", None)

    conn = get_db()
    c = conn.cursor()

    if severity:
        c.execute("SELECT * FROM alerts WHERE severity = ? ORDER BY id DESC LIMIT ?", (severity, limit))
    else:
        c.execute("SELECT * FROM alerts ORDER BY id DESC LIMIT ?", (limit,))

    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(rows)


@app.route("/api/alerts/<int:alert_id>/ack", methods=["POST"])
def ack_alert(alert_id):
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE alerts SET acknowledged = 1 WHERE id = ?", (alert_id,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/devices/<mac>/known", methods=["POST"])
def mark_known(mac):
    data = request.get_json() or {}
    label = data.get("label", "")
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE devices SET known = 1, label = ? WHERE mac = ?", (label, mac))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/devices/<mac>/unknown", methods=["POST"])
def mark_unknown(mac):
    conn = get_db()
    c = conn.cursor()
    c.execute("UPDATE devices SET known = 0, label = '' WHERE mac = ?", (mac,))
    conn.commit()
    conn.close()
    return jsonify({"ok": True})


@app.route("/api/scans")
def scans():
    limit = request.args.get("limit", 20, type=int)
    conn = get_db()
    c = conn.cursor()
    c.execute("SELECT * FROM scans ORDER BY id DESC LIMIT ?", (limit,))
    rows = [dict(r) for r in c.fetchall()]
    conn.close()
    return jsonify(rows)


if __name__ == "__main__":
    app.run(host="0.0.0.0", port=PORT)
