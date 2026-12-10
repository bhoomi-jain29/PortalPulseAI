import socket
from dataclasses import asdict
from pathlib import Path
from unittest.mock import MagicMock, patch

import requests

from modules.ai_diagnosis import build_diagnosis_summary
from modules.monitoring import (
    fetch_latest_audit,
    fetch_latest_workflow_run,
    init_db,
    save_scan_record,
    save_workflow_run,
)
from modules.website_audit import run_website_audit
from modules.workflow_testing import WorkflowStep, run_workflow_test


def _mock_http_response(status_code=200, html="<html lang='en'><head><title>NIST</title><meta name='viewport' content='width=device-width'></head><body><h1>National Institute of Standards and Technology</h1></body></html>"):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = {}
    resp.iter_content.return_value = [html.encode("utf-8")]
    resp.close.return_value = None
    return resp


def test_same_host_succeeds_in_both_audit_and_workflow():
    with patch("modules.website_audit.socket.getaddrinfo") as mock_dns, patch(
        "modules.website_audit.requests.request", return_value=_mock_http_response()
    ):
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("129.6.13.19", 443))]

        audit = run_website_audit("https://www.nist.gov", "Government")
        wf = run_workflow_test(
            "NIST Public Flow",
            "https://www.nist.gov",
            [
                WorkflowStep(
                    name="Landing",
                    url="https://www.nist.gov",
                    expected_status=200,
                    expected_text="National Institute",
                )
            ],
        )

        assert audit.available is True
        assert audit.status_code == 200
        assert wf.overall_passed is True
        assert wf.steps[0].passed is True
        assert wf.steps[0].status_code == 200


def test_workflow_distinguishes_dns_connection_http_and_text_failures():
    # 1. DNS Failure at Step 1 (with base URL validated cleanly)
    call_count = {"n": 0}

    def dns_side_effect(host, port, family=0, type=0):
        call_count["n"] += 1
        if host == "www.nist.gov":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("129.6.13.19", port))]
        raise socket.gaierror(-2, "Name or service not known")

    with patch("modules.website_audit.socket.getaddrinfo", side_effect=dns_side_effect), patch(
        "modules.website_audit.time.sleep"
    ):
        res_dns = run_workflow_test(
            "DNS Fail Flow",
            "https://www.nist.gov",
            [WorkflowStep(name="Step 1", url="https://missing-host.example.invalid")],
        )
        assert res_dns.overall_passed is False
        assert res_dns.steps[0].error_type == "DNS Failure"

    # 2. Connection Failure
    with patch("modules.website_audit.socket.getaddrinfo") as mock_dns, patch(
        "modules.website_audit.requests.request",
        side_effect=requests.exceptions.Timeout("Read timed out"),
    ):
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("129.6.13.19", 443))]
        res_conn = run_workflow_test(
            "Timeout Flow",
            "https://www.nist.gov",
            [WorkflowStep(name="Step 1", url="https://www.nist.gov")],
        )
        assert res_conn.overall_passed is False
        assert res_conn.steps[0].error_type == "Connection Failure"

    # 3. HTTP Error (404 when expecting 200)
    with patch("modules.website_audit.socket.getaddrinfo") as mock_dns, patch(
        "modules.website_audit.requests.request",
        return_value=_mock_http_response(status_code=404, html="<html><body>Not Found</body></html>"),
    ):
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("129.6.13.19", 443))]
        res_http = run_workflow_test(
            "HTTP 404 Flow",
            "https://www.nist.gov",
            [WorkflowStep(name="Step 1", url="https://www.nist.gov/missing", expected_status=200)],
        )
        assert res_http.overall_passed is False
        assert res_http.steps[0].error_type == "HTTP Error"

    # 4. Expected Text Mismatch
    with patch("modules.website_audit.socket.getaddrinfo") as mock_dns, patch(
        "modules.website_audit.requests.request",
        return_value=_mock_http_response(status_code=200, html="<html><body>Welcome</body></html>"),
    ):
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("129.6.13.19", 443))]
        res_txt = run_workflow_test(
            "Text Mismatch Flow",
            "https://www.nist.gov",
            [
                WorkflowStep(
                    name="Step 1",
                    url="https://www.nist.gov",
                    expected_status=200,
                    expected_text="Nonexistent Phrase",
                )
            ],
        )
        assert res_txt.overall_passed is False
        assert res_txt.steps[0].error_type == "Text Missing"


def test_persisted_healthy_audit_populates_ai_diagnosis_across_sessions(tmp_path: Path):
    db_file = tmp_path / "test_persist.db"
    conn = init_db(db_file)

    with patch("modules.website_audit.socket.getaddrinfo") as mock_dns, patch(
        "modules.website_audit.requests.request", return_value=_mock_http_response()
    ):
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("129.6.13.19", 443))]
        audit = run_website_audit("https://www.nist.gov", "Government")
        wf = run_workflow_test(
            "NIST Flow",
            "https://www.nist.gov",
            [WorkflowStep(name="Home", url="https://www.nist.gov", expected_status=200)],
        )

    save_scan_record(conn, asdict(audit), is_demo=False)
    save_workflow_run(conn, asdict(wf))
    conn.close()

    # Simulate a brand-new Streamlit session re-opening SQLite
    conn2 = init_db(db_file)
    restored_audit = fetch_latest_audit(conn2, include_demo=False)
    restored_wf = fetch_latest_workflow_run(conn2)
    conn2.close()

    assert restored_audit is not None
    assert restored_wf is not None

    summary = build_diagnosis_summary(audit=restored_audit, workflow=restored_wf)
    assert summary.has_context is True
    assert summary.status == "No significant issues detected"
    assert len(summary.confirmed_checks) >= 4
    assert "HTTP 200" in summary.confirmed_checks[0]
