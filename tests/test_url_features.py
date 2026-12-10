from modules.phishing_detection import extract_url_features


def test_extract_features_valid_https():
    feats = extract_url_features("https://www.usa.gov/benefits")
    assert feats is not None
    assert feats["is_https"] == 1.0
    assert feats["has_ip_address"] == 0.0
    assert feats["has_at_symbol"] == 0.0


def test_extract_features_suspicious_ip_phish():
    feats = extract_url_features("http://192.168.1.45/paypal-login/verify-account.php")
    assert feats is not None
    assert feats["is_https"] == 0.0
    assert feats["has_ip_address"] == 1.0
    assert feats["suspicious_keyword_count"] >= 2.0


def test_extract_features_invalid_scheme():
    assert extract_url_features("ftp://example.com/file") is None
    assert extract_url_features("not-a-url") is None
