from __future__ import annotations

import math
import re
from collections import Counter
from typing import Dict, List, Optional
from urllib.parse import urlparse

SUSPICIOUS_KEYWORDS = [
    "login",
    "signin",
    "verify",
    "update",
    "secure",
    "account",
    "banking",
    "confirm",
    "billing",
    "password",
    "unlock",
    "kyc",
    "refund",
    "claim",
    "suspended",
    "otp",
    "token",
    "wallet",
    "seed",
    "webscr",
]

SUSPICIOUS_TLDS = {
    "tk",
    "ml",
    "ga",
    "cf",
    "gq",
    "xyz",
    "top",
    "work",
    "click",
    "buzz",
    "rest",
    "icu",
    "cfd",
    "info",
}

TRUSTED_DOMAINS = {
    "usa.gov",
    "gov.uk",
    "india.gov.in",
    "nasa.gov",
    "irs.gov",
    "cdc.gov",
    "nist.gov",
    "mit.edu",
    "stanford.edu",
    "ox.ac.uk",
    "harvard.edu",
    "chase.com",
    "bankofamerica.com",
    "fdic.gov",
    "amazon.com",
    "shopify.com",
    "stripe.com",
    "github.com",
    "wikipedia.org",
    "python.org",
    "example.com",
}

KNOWN_THREAT_HOSTS = {
    "paypa1-security-center.com",
    "bankofamerica-verify.xyz",
    "chase-online-help.top",
    "portal-verify.tk",
    "microsoftonline-auth-portal.icu",
    "evil-login.xyz",
}

FEATURE_ORDER = [
    "url_length",
    "hostname_length",
    "path_length",
    "dot_count",
    "hyphen_count",
    "underscore_count",
    "slash_count",
    "digit_count",
    "special_char_count",
    "has_ip_address",
    "has_at_symbol",
    "has_double_slash_redirect",
    "is_https",
    "subdomain_count",
    "suspicious_keyword_count",
    "suspicious_tld",
    "entropy",
]


def shannon_entropy(text: str) -> float:
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return round(
        -sum((c / length) * math.log2(c / length) for c in counts.values()),
        4,
    )


def extract_url_features(raw_url: str) -> Optional[Dict[str, float]]:
    url = raw_url.strip()
    if not url:
        return None
    parsed = urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        return None

    hostname = parsed.hostname.lower()
    path_query = f"{parsed.path}{('?' + parsed.query) if parsed.query else ''}"
    without_proto = re.sub(r"^https?://", "", url, flags=re.IGNORECASE)
    has_ip = 1 if re.match(r"^(\d{1,3}\.){3}\d{1,3}$", hostname) else 0
    parts = [p for p in hostname.split(".") if p]
    tld = parts[-1] if parts else ""
    subdomains = 0 if has_ip else max(0, len(parts) - 2)
    lower_url = url.lower()

    return {
        "url_length": float(len(url)),
        "hostname_length": float(len(hostname)),
        "path_length": float(len(path_query)),
        "dot_count": float(hostname.count(".")),
        "hyphen_count": float(url.count("-")),
        "underscore_count": float(url.count("_")),
        "slash_count": float(without_proto.count("/")),
        "digit_count": float(sum(ch.isdigit() for ch in url)),
        "special_char_count": float(sum(url.count(ch) for ch in "@?=&#%")),
        "has_ip_address": float(has_ip),
        "has_at_symbol": float(1 if "@" in url else 0),
        "has_double_slash_redirect": float(1 if "//" in without_proto else 0),
        "is_https": float(1 if parsed.scheme == "https" else 0),
        "subdomain_count": float(subdomains),
        "suspicious_keyword_count": float(sum(1 for kw in SUSPICIOUS_KEYWORDS if kw in lower_url)),
        "suspicious_tld": float(1 if tld in SUSPICIOUS_TLDS else 0),
        "entropy": shannon_entropy(hostname + parsed.path),
    }


def explain_url_features(raw_url: str, features: Dict[str, float]) -> List[Dict[str, str]]:
    parsed = urlparse(raw_url.strip())
    hostname = (parsed.hostname or "").lower()
    tld = hostname.split(".")[-1] if "." in hostname else ""
    explanations: List[Dict[str, str]] = []

    if features["has_ip_address"]:
        explanations.append(
            {
                "feature": "IP Address Host",
                "impact": "Suspicious Indicator",
                "detail": "Direct IPv4 address used instead of a registered domain name.",
            }
        )
    if features["has_at_symbol"]:
        explanations.append(
            {
                "feature": "@ Symbol Obfuscation",
                "impact": "Suspicious Indicator",
                "detail": "Contains @ character which can mask the true destination host.",
            }
        )
    if features["suspicious_tld"]:
        explanations.append(
            {
                "feature": f"High-Risk TLD (.{tld})",
                "impact": "Suspicious Indicator",
                "detail": "Top-level domain appears frequently in disposable phishing URLs.",
            }
        )
    if features["suspicious_keyword_count"] > 0:
        explanations.append(
            {
                "feature": "Credential Keywords",
                "impact": "Suspicious Indicator",
                "detail": f"Detected {int(features['suspicious_keyword_count'])} login/verification keyword(s).",
            }
        )
    if features["hyphen_count"] >= 3 or features["subdomain_count"] >= 2:
        explanations.append(
            {
                "feature": "Hostname Complexity",
                "impact": "Suspicious Indicator",
                "detail": f"{int(features['hyphen_count'])} hyphens and {int(features['subdomain_count'])} subdomains.",
            }
        )
    if not features["is_https"]:
        explanations.append(
            {
                "feature": "Transport Security",
                "impact": "Suspicious Indicator",
                "detail": "URL uses unencrypted HTTP.",
            }
        )
    else:
        explanations.append(
            {
                "feature": "Transport Security",
                "impact": "Reassuring Signal",
                "detail": "HTTPS scheme present (note: phishing sites can also use HTTPS).",
            }
        )
    return explanations
