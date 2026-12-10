from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Dict, List

DEFAULT_DB_PATH = Path(__file__).resolve().parent.parent / "data" / "portalpulse_py.db"


def init_db(db_path: Path = DEFAULT_DB_PATH) -> sqlite3.Connection:
    db_path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(db_path), check_same_thread=False)
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS scans (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            category TEXT NOT NULL,
            available INTEGER NOT NULL,
            status_code INTEGER,
            response_time_ms INTEGER NOT NULL,
            health_status TEXT NOT NULL,
            payload_json TEXT NOT NULL,
            scanned_at TEXT NOT NULL,
            is_demo INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            message TEXT NOT NULL,
            created_at TEXT NOT NULL,
            is_demo INTEGER NOT NULL DEFAULT 0
        )
        """
    )
    conn.execute(
        """
        CREATE TABLE IF NOT EXISTS url_checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            classification TEXT NOT NULL,
            probability REAL NOT NULL,
            features_json TEXT NOT NULL,
            assessed_at TEXT NOT NULL
        )
        """
    )
    conn.commit()
    return conn


def save_scan_record(
    conn: sqlite3.Connection, audit_dict: Dict, is_demo: bool = False
) -> List[Dict]:
    prev = conn.execute(
        "SELECT available, response_time_ms FROM scans WHERE url = ? AND is_demo = 0 ORDER BY id DESC LIMIT 5",
        (audit_dict["url"],),
    ).fetchall()

    conn.execute(
        """
        INSERT INTO scans (url, category, available, status_code, response_time_ms, health_status, payload_json, scanned_at, is_demo)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            audit_dict["url"],
            audit_dict["category"],
            1 if audit_dict["available"] else 0,
            audit_dict["status_code"],
            audit_dict["response_time_ms"],
            audit_dict["health_status"],
            json.dumps(audit_dict),
            audit_dict["scanned_at"],
            1 if is_demo else 0,
        ),
    )

    alerts = []
    if prev and not is_demo:
        avg_lat = sum(r[1] for r in prev) / len(prev)
        if prev[0][0] == 1 and not audit_dict["available"]:
            msg = f"Availability drop detected on {audit_dict['url']}."
            conn.execute(
                "INSERT INTO alerts (url, alert_type, severity, message, created_at, is_demo) VALUES (?, ?, ?, ?, ?, 0)",
                (audit_dict["url"], "Availability Drop", "Critical", msg, audit_dict["scanned_at"]),
            )
            alerts.append({"type": "Availability Drop", "severity": "Critical", "message": msg})
        elif audit_dict["available"] and audit_dict["response_time_ms"] > max(1200, avg_lat * 1.8):
            msg = f"Latency spike on {audit_dict['url']}: {audit_dict['response_time_ms']} ms vs {int(avg_lat)} ms avg."
            conn.execute(
                "INSERT INTO alerts (url, alert_type, severity, message, created_at, is_demo) VALUES (?, ?, ?, ?, ?, 0)",
                (audit_dict["url"], "Latency Spike", "High", msg, audit_dict["scanned_at"]),
            )
            alerts.append({"type": "Latency Spike", "severity": "High", "message": msg})

    conn.commit()
    return alerts


def save_url_check(
    conn: sqlite3.Connection, url: str, classification: str, probability: float, features: Dict, assessed_at: str
) -> None:
    conn.execute(
        "INSERT INTO url_checks (url, classification, probability, features_json, assessed_at) VALUES (?, ?, ?, ?, ?)",
        (url, classification, probability, json.dumps(features), assessed_at),
    )
    conn.commit()


def fetch_scans(conn: sqlite3.Connection, include_demo: bool = True) -> List[Dict]:
    query = (
        "SELECT id, payload_json, is_demo FROM scans ORDER BY id DESC LIMIT 100"
        if include_demo
        else "SELECT id, payload_json, is_demo FROM scans WHERE is_demo = 0 ORDER BY id DESC LIMIT 100"
    )
    rows = conn.execute(query).fetchall()
    result = []
    for row_id, payload_json, is_demo in rows:
        item = json.loads(payload_json)
        item["id"] = row_id
        item["is_demo"] = bool(is_demo)
        result.append(item)
    return result


def fetch_alerts(conn: sqlite3.Connection, include_demo: bool = True) -> List[Dict]:
    query = (
        "SELECT id, url, alert_type, severity, message, created_at, is_demo FROM alerts ORDER BY id DESC LIMIT 50"
        if include_demo
        else "SELECT id, url, alert_type, severity, message, created_at, is_demo FROM alerts WHERE is_demo = 0 ORDER BY id DESC LIMIT 50"
    )
    rows = conn.execute(query).fetchall()
    return [
        {
            "id": r[0],
            "url": r[1],
            "alert_type": r[2],
            "severity": r[3],
            "message": r[4],
            "created_at": r[5],
            "is_demo": bool(r[6]),
        }
        for r in rows
    ]
