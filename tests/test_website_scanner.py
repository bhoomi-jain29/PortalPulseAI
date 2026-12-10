import socket
from unittest.mock import MagicMock, patch

import pytest
import requests

from modules.website_audit import (
    ConnectionFailureError,
    DNSResolutionError,
    URLValidationError,
    is_private_or_reserved_ip,
    run_website_audit,
    safe_passive_fetch,
    validate_public_http_url,
)


def _mock_response(status_code=200, body=b"<html><head><title>NIST</title><meta name='viewport' content='width=device-width'></head><html lang='en'><body>NIST Portal</body></html>", headers=None):
    resp = MagicMock()
    resp.status_code = status_code
    resp.headers = headers or {}
    resp.iter_content.return_value = [body]
    resp.close.return_value = None
    return resp


def test_blocks_private_ips():
    assert is_private_or_reserved_ip("127.0.0.1") is True
    assert is_private_or_reserved_ip("10.0.0.5") is True
    assert is_private_or_reserved_ip("192.168.1.1") is True
    assert is_private_or_reserved_ip("169.254.169.254") is True
    assert is_private_or_reserved_ip("8.8.8.8") is False


def test_validate_url_blocks_localhost_and_non_http():
    with pytest.raises(URLValidationError):
        validate_public_http_url("http://localhost:8000")
    with pytest.raises(URLValidationError):
        validate_public_http_url("http://127.0.0.1/admin")
    with pytest.raises(URLValidationError):
        validate_public_http_url("file:///etc/passwd")


def test_dns_resolving_to_private_ip_is_blocked():
    with patch("modules.website_audit.socket.getaddrinfo") as mock_dns:
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", 443))]
        with pytest.raises(URLValidationError, match="restricted address"):
            validate_public_http_url("https://rebind.example.com")


def test_redirect_to_loopback_is_blocked():
    with patch("modules.website_audit.socket.getaddrinfo") as mock_dns, patch(
        "modules.website_audit.requests.request"
    ) as mock_req:
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        mock_req.return_value = _mock_response(
            status_code=302,
            body=b"",
            headers={"Location": "http://127.0.0.1/internal"},
        )
        with pytest.raises(URLValidationError):
            safe_passive_fetch("https://public.example.com")


def test_consistent_dns_ipv4_fallback_and_audit_success():
    # Simulates AF_UNSPEC failing in an IPv6-disabled environment while AF_INET succeeds
    def fake_getaddrinfo(host, port, family=0, type=0):
        if family == socket.AF_UNSPEC:
            raise socket.gaierror(-2, "Name or service not known")
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("129.6.13.19", port))]

    with patch("modules.website_audit.socket.getaddrinfo", side_effect=fake_getaddrinfo), patch(
        "modules.website_audit.requests.request", return_value=_mock_response()
    ):
        audit = run_website_audit("https://www.nist.gov", "Government")
        assert audit.available is True
        assert audit.status_code == 200
        assert audit.https_used is True


def test_dns_failure_raises_distinct_error():
    with patch("modules.website_audit.socket.getaddrinfo", side_effect=socket.gaierror(-2, "Name or service not known")), patch(
        "modules.website_audit.time.sleep"
    ):
        with pytest.raises(DNSResolutionError):
            validate_public_http_url("https://nonexistent.invalid")


def test_connection_timeout_raises_connection_failure():
    with patch("modules.website_audit.socket.getaddrinfo") as mock_dns, patch(
        "modules.website_audit.requests.request",
        side_effect=requests.exceptions.ConnectTimeout("timed out"),
    ):
        mock_dns.return_value = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]
        with pytest.raises(ConnectionFailureError):
            safe_passive_fetch("https://example.com")
