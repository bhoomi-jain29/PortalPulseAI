from __future__ import annotations

import json
from pathlib import Path
from typing import Dict, List

import joblib
import numpy as np
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split

from ml.train import MODEL_DIR, REGISTRY_PATH, load_and_clean_dataset, train_model
from modules.phishing_detection import FEATURE_ORDER


def evaluate_active_model() -> Dict:
    if not REGISTRY_PATH.exists():
        return train_model()
    meta = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    model_path = MODEL_DIR / meta["artifact_file"]
    if not model_path.exists():
        return train_model(seed=meta.get("random_seed", 42), version=meta.get("active_version", "v1.0.0"))

    pipeline = joblib.load(model_path)
    _, df_clean = load_and_clean_dataset()
    X = df_clean[FEATURE_ORDER].values
    y = df_clean["label"].values
    _, X_test, _, y_test = train_test_split(
        X, y, test_size=0.2, random_state=meta.get("random_seed", 42), stratify=y
    )
    preds = pipeline.predict(X_test)
    cm = confusion_matrix(y_test, preds, labels=[0, 1])

    return {
        "active_version": meta["active_version"],
        "accuracy": round(float(accuracy_score(y_test, preds)), 4),
        "precision": round(float(precision_score(y_test, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_test, preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_test, preds, zero_division=0)), 4),
        "confusion_matrix": {
            "tn": int(cm[0][0]),
            "fp": int(cm[0][1]),
            "fn": int(cm[1][0]),
            "tp": int(cm[1][1]),
        },
        "test_rows": int(len(y_test)),
    }


def compute_drift(incoming_feature_dicts: List[Dict[str, float]]) -> Dict:
    if not REGISTRY_PATH.exists():
        train_model()
    meta = json.loads(REGISTRY_PATH.read_text(encoding="utf-8"))
    if not incoming_feature_dicts:
        return {
            "sample_count": 0,
            "status": "Insufficient Live Data",
            "note": "Input distribution drift alone does not prove model accuracy has declined.",
            "features": [],
        }

    monitored = ["url_length", "hostname_length", "dot_count", "hyphen_count", "subdomain_count", "suspicious_keyword_count", "entropy"]
    stats = []
    for fname in monitored:
        idx = FEATURE_ORDER.index(fname)
        train_mean = meta["train_means"][idx]
        train_std = meta["train_stds"][idx] or 1.0
        inc_mean = float(np.mean([d[fname] for d in incoming_feature_dicts]))
        z_shift = abs(inc_mean - train_mean) / train_std
        status = "High Shift" if z_shift >= 1.5 else ("Moderate Shift" if z_shift >= 0.75 else "Stable")
        stats.append(
            {
                "feature": fname,
                "train_mean": round(train_mean, 2),
                "incoming_mean": round(inc_mean, 2),
                "z_shift": round(z_shift, 2),
                "status": status,
            }
        )

    overall = "Drift Detected" if any(s["status"] != "Stable" for s in stats) else "Nominal"
    return {
        "sample_count": len(incoming_feature_dicts),
        "status": overall,
        "note": "Feature drift indicates incoming URL inputs differ from training baselines; it does not automatically prove accuracy has declined.",
        "features": stats,
    }


if __name__ == "__main__":
    print(json.dumps(evaluate_active_model(), indent=2))
