
from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, Tuple

import joblib
import mlflow
import mlflow.sklearn
import numpy as np
import pandas as pd
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
)
from sklearn.model_selection import train_test_split
from sklearn.pipeline import Pipeline
from sklearn.preprocessing import StandardScaler

from modules.phishing_detection import FEATURE_ORDER, extract_url_features

ROOT_DIR = Path(__file__).resolve().parent.parent
DATA_PATH = ROOT_DIR / "data" / "phishing_urls.csv"
MODEL_DIR = ROOT_DIR / "ml" / "model"
REGISTRY_PATH = MODEL_DIR / "registry.json"


def load_and_clean_dataset(csv_path: Path = DATA_PATH) -> Tuple[int, pd.DataFrame]:
    df_raw = pd.read_csv(csv_path)
    raw_count = len(df_raw)

    df = df_raw.dropna(subset=["url", "label"]).copy()
    df["url"] = df["url"].astype(str).str.strip()
    df["label"] = pd.to_numeric(df["label"], errors="coerce")
    df = df[df["label"].isin([0, 1])].copy()
    df["label"] = df["label"].astype(int)

    df["url_norm"] = df["url"].str.lower()
    df = df.drop_duplicates(subset=["url_norm"]).drop(columns=["url_norm"])

    feature_rows = []
    valid_indices = []

    for idx, url in df["url"].items():
        feats = extract_url_features(url)
        if feats is not None:
            feature_rows.append([feats[col] for col in FEATURE_ORDER])
            valid_indices.append(idx)

    df_clean = df.loc[valid_indices].reset_index(drop=True)
    feat_df = pd.DataFrame(feature_rows, columns=FEATURE_ORDER)

    return raw_count, pd.concat([df_clean, feat_df], axis=1)


def train_model(
    seed: int = 42,
    version: str = "v1.0.0",
    update_registry: bool = True,
) -> Dict:

    raw_count, df_clean = load_and_clean_dataset()

    X = df_clean[FEATURE_ORDER].values
    y = df_clean["label"].values

    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.2,
        random_state=seed,
        stratify=y,
    )

    pipeline = Pipeline(
        [
            ("scaler", StandardScaler()),
            (
                "clf",
                LogisticRegression(
                    random_state=seed,
                    max_iter=1000,
                    C=1.0,
                ),
            ),
        ]
    )

    pipeline.fit(X_train, y_train)

    preds = pipeline.predict(X_test)

    acc = float(accuracy_score(y_test, preds))
    prec = float(precision_score(y_test, preds, zero_division=0))
    rec = float(recall_score(y_test, preds, zero_division=0))
    f1 = float(f1_score(y_test, preds, zero_division=0))

    cm = confusion_matrix(y_test, preds, labels=[0, 1])

    MODEL_DIR.mkdir(parents=True, exist_ok=True)

    artifact_name = f"url_classifier_{version}.joblib"
    artifact_path = MODEL_DIR / artifact_name

    joblib.dump(pipeline, artifact_path)

    # Save training feature baseline for drift monitoring
    train_means = np.mean(X_train, axis=0).tolist()
    train_stds = np.std(X_train, axis=0).tolist()

    # MLflow experiment tracking
    mlflow.set_tracking_uri("sqlite:///mlflow.db")
    mlflow.set_experiment("PortalPulse AI")

    with mlflow.start_run(
        run_name=f"logreg_{version}_seed{seed}"
    ) as run:

        mlflow.log_param("algorithm", "LogisticRegression")
        mlflow.log_param("random_seed", seed)
        mlflow.log_param("model_version", version)
        mlflow.log_param("cleaned_rows", len(df_clean))

        mlflow.log_metric("accuracy", acc)
        mlflow.log_metric("precision", prec)
        mlflow.log_metric("recall", rec)
        mlflow.log_metric("f1_score", f1)

        mlflow.sklearn.log_model(
            pipeline,
            artifact_path="model",
        )

        run_id = run.info.run_id

    metadata = {
        "active_version": version,
        "artifact_file": artifact_name,
        "algorithm": "LogisticRegression (StandardScaler Pipeline)",
        "random_seed": seed,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "raw_rows": raw_count,
        "cleaned_rows": int(len(df_clean)),
        "train_rows": int(len(X_train)),
        "test_rows": int(len(X_test)),
        "metrics": {
            "accuracy": round(acc, 4),
            "precision": round(prec, 4),
            "recall": round(rec, 4),
            "f1_score": round(f1, 4),
            "confusion_matrix": {
                "tn": int(cm[0][0]),
                "fp": int(cm[0][1]),
                "fn": int(cm[1][0]),
                "tp": int(cm[1][1]),
            },
        },
        "feature_order": FEATURE_ORDER,
        "train_means": [
            round(float(x), 6) for x in train_means
        ],
        "train_stds": [
            round(float(x if x > 1e-9 else 1.0), 6)
            for x in train_stds
        ],
        "mlflow_run_id": run_id,
    }

    # Only update the production registry when requested.
    if update_registry:
        REGISTRY_PATH.write_text(
            json.dumps(metadata, indent=2),
            encoding="utf-8",
        )

    return metadata


if __name__ == "__main__":
    result = train_model()
    print(json.dumps(result, indent=2))
