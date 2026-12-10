from __future__ import annotations

import json
import sqlite3
from pathlib import Path
from typing import Dict, List, Optional

from modules.website_audit import AuditFinding, WebsiteAuditResult
from modules.workflow_testing import WorkflowStepResult, WorkflowTestResult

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
        CREATE TABLE IF NOT EXISTS workflow_runs (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            workflow_name TEXT NOT NULL,
            target_base_url TEXT NOT NULL,
            workflow_scope TEXT NOT NULL,
            overall_passed INTEGER NOT NULL,
            failed_step_index INTEGER,
            failed_step_name TEXT,
            payload_json TEXT NOT NULL,
            tested_at TEXT NOT NULL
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


def save_workflow_run(conn: sqlite3.Connection, workflow_dict: Dict) -> None:
    conn.execute(
        """
        INSERT INTO workflow_runs (
            workflow_name, target_base_url, workflow_scope, overall_passed,
            failed_step_index, failed_step_name, payload_json, tested_at
        ) VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (
            workflow_dict["workflow_name"],
            workflow_dict["target_base_url"],
            workflow_dict["workflow_scope"],
            1 if workflow_dict["overall_passed"] else 0,
            workflow_dict.get("failed_step_index"),
            workflow_dict.get("failed_step_name"),
            json.dumps(workflow_dict),
            workflow_dict["tested_at"],
        ),
    )
    conn.commit()


def fetch_latest_audit(
    conn: sqlite3.Connection, include_demo: bool = False
) -> Optional[WebsiteAuditResult]:
    query = (
        "SELECT payload_json FROM scans ORDER BY id DESC LIMIT 1"
        if include_demo
        else "SELECT payload_json FROM scans WHERE is_demo = 0 ORDER BY id DESC LIMIT 1"
    )
    row = conn.execute(query).fetchone()
    if not row:
        return None
    data = json.loads(row[0])
    findings = [AuditFinding(**f) for f in data.get("findings", [])]
    return WebsiteAuditResult(
        url=data["url"],
        final_url=data.get("final_url", data["url"]),
        category=data.get("category", "Other Public Website"),
        available=bool(data.get("available", False)),
        status_code=data.get("status_code"),
        response_time_ms=int(data.get("response_time_ms", 0)),
        page_title=data.get("page_title", ""),
        https_used=bool(data.get("https_used", False)),
        redirect_count=int(data.get("redirect_count", 0)),
        redirect_chain=list(data.get("redirect_chain", [])),
        broken_links=list(data.get("broken_links", [])),
        checked_links_count=int(data.get("checked_links_count", 0)),
        total_links_found=int(data.get("total_links_found", 0)),
        missing_alt_count=int(data.get("missing_alt_count", 0)),
        total_images_count=int(data.get("total_images_count", 0)),
        has_viewport_meta=bool(data.get("has_viewport_meta", False)),
        viewport_content=data.get("viewport_content", ""),
        forms_count=int(data.get("forms_count", 0)),
        forms_without_labels_count=int(data.get("forms_without_labels_count", 0)),
        has_lang_attr=bool(data.get("has_lang_attr", False)),
        findings=findings,
        health_summary=data.get("health_summary", ""),
        health_status=data.get("health_status", "Healthy"),
        scanned_at=data.get("scanned_at", ""),
        is_demo=bool(data.get("is_demo", False)),
    )


def fetch_latest_workflow_run(conn: sqlite3.Connection) -> Optional[WorkflowTestResult]:
    row = conn.execute(
        "SELECT payload_json FROM workflow_runs ORDER BY id DESC LIMIT 1"
    ).fetchone()
    if not row:
        return None
    data = json.loads(row[0])
    steps = [WorkflowStepResult(**s) for s in data.get("steps", [])]
    return WorkflowTestResult(
        workflow_name=data["workflow_name"],
        target_base_url=data["target_base_url"],
        workflow_scope=data["workflow_scope"],
        overall_passed=bool(data["overall_passed"]),
        failed_step_index=data.get("failed_step_index"),
        failed_step_name=data.get("failed_step_name"),
        steps=steps,
        tested_at=data.get("tested_at", ""),
    )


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
