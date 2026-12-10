import pytest

from modules.website_audit import is_private_or_reserved_ip, validate_public_http_url


def test_blocks_private_ips():
    assert is_private_or_reserved_ip("127.0.0.1") is True
    assert is_private_or_reserved_ip("10.0.0.5") is True
    assert is_private_or_reserved_ip("192.168.1.1") is True
    assert is_private_or_reserved_ip("169.254.169.254") is True
    assert is_private_or_reserved_ip("8.8.8.8") is False


def test_validate_url_blocks_localhost_and_non_http():
    with pytest.raises(ValueError):
        validate_public_http_url("http://localhost:8000")
    with pytest.raises(ValueError):
        validate_public_http_url("http://127.0.0.1/admin")
    with pytest.raises(ValueError):
        validate_public_http_url("file:///etc/passwd")
