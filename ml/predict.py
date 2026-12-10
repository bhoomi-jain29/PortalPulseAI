from __future__ import annotations

import json
from datetime import datetime, timezone
from typing import Dict
from urllib.parse import urlparse

import joblib
import numpy as np

from ml.train import MODEL_DIR, REGISTRY_PATH, train_model
from modules.phishing_detection import (
    FEATURE_ORDER,
    KNOWN_THREAT_HOSTS,
    TRUSTED_DOMAINS,
    explain_url_features,
    extract_url_features,
)


def _load_pipeline_and_meta():
    if not REGISTRY_PATH.exists():
        train_model()
    meta = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    model_path = MODEL_DIR / meta["artifact_file"]
    if not model_path.exists():
        meta = train_model(seed=meta.get("random_seed", 42), version=meta.get("active_version", "v1.0.0"))
        model_path = MODEL_DIR / meta["artifact_file"]
    return joblib.load(model_path), meta


def predict_url_trust(raw_url: str) -> Dict:
    features = extract_url_features(raw_url)
    if features is None:
        return {
            "url": raw_url,
            "hostname": "invalid",
            "classification": "Unverified",
            "probability": 0.0,
            "trusted_domain_match": False,
            "known_threat_match": False,
            "explanations": [
                {
                    "feature": "URL Format",
                    "impact": "Suspicious Indicator",
                    "detail": "Could not parse as a valid http:// or https:// URL.",
                }
            ],
            "features": {},
            "model_version": "N/A",
            "assessed_at": datetime.now(timezone.utc).isoformat(),
        }

    pipeline, meta = _load_pipeline_and_meta()
    vec = np.array([[features[f] for f in FEATURE_ORDER]])
    prob = float(pipeline.predict_proba(vec)[0][1])

    hostname = (urlparse(raw_url.strip()).hostname or "").lower()
    trusted_match = any(hostname == d or hostname.endswith(f".{d}") for d in TRUSTED_DOMAINS)
    threat_match = any(hostname == t or hostname.endswith(f".{t}") for t in KNOWN_THREAT_HOSTS)

    if threat_match:
        label = "Known malicious according to threat data"
    elif prob >= 0.55 or (features["has_ip_address"] == 1 and not trusted_match) or features["has_at_symbol"] == 1:
        label = "Suspicious"
    elif trusted_match or prob < 0.35:
        label = "Low risk based on available checks"
    else:
        label = "Unverified"

    return {
        "url": raw_url.strip(),
        "hostname": hostname,
        "classification": label,
        "probability": round(prob, 4),
        "trusted_domain_match": trusted_match,
        "known_threat_match": threat_match,
        "explanations": explain_url_features(raw_url, features),
        "features": features,
        "model_version": meta["active_version"],
        "assessed_at": datetime.now(timezone.utc).isoformat(),
    }
