# ml/training/benchmark_models.py
"""
Multi-Model Benchmark & Evaluation Report Generator.

Compares Logistic Regression, Decision Tree, HistGradientBoosting,
Random Forest, and XGBoost (when installed) on a domain-grouped split
of the 41-feature URL dataset, saving results to:
    ml/saved_models/evaluation_report.json
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    accuracy_score,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)
from sklearn.model_selection import StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.services.url_features_v6 import extract_url_features

DATASET_PATH = PROJECT_ROOT / "ml" / "dataset" / "prepared" / "training_urls_v3.csv"
REPORT_PATH = PROJECT_ROOT / "ml" / "saved_models" / "evaluation_report.json"


def _extract_group_domain(url: str) -> str:
    try:
        host = (urlsplit(str(url)).hostname or "").lower().strip(".")
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "unknown")
    except Exception:
        return "unknown"


def _evaluate(model, X_val: np.ndarray, y_val: np.ndarray) -> dict:
    probs = model.predict_proba(X_val)[:, 1]
    preds = (probs >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y_val, preds, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "accuracy": round(float(accuracy_score(y_val, preds)), 4),
        "precision": round(float(precision_score(y_val, preds, zero_division=0)), 4),
        "recall": round(float(recall_score(y_val, preds, zero_division=0)), 4),
        "f1_score": round(float(f1_score(y_val, preds, zero_division=0)), 4),
        "roc_auc": round(float(roc_auc_score(y_val, probs)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def run_benchmark(sample_size: int = 25000) -> dict:
    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET_PATH}")

    df = pd.read_csv(DATASET_PATH)
    url_col = "url" if "url" in df.columns else df.columns[0]
    label_col = "label" if "label" in df.columns else ("target" if "target" in df.columns else df.columns[1])
    df = df[[url_col, label_col]].dropna().drop_duplicates(subset=[url_col])

    if len(df) > sample_size:
        df = df.sample(n=sample_size, random_state=42).reset_index(drop=True)

    feature_rows = []
    labels = []
    groups = []
    feature_names = None

    for row in df.itertuples(index=False):
        url = str(row[0]).strip()
        label = int(row[1])
        feats = extract_url_features(url)
        if feature_names is None:
            feature_names = list(feats.keys())
        feature_rows.append([float(feats[k]) for k in feature_names])
        labels.append(label)
        groups.append(_extract_group_domain(url))

    X = np.asarray(feature_rows, dtype=np.float32)
    y = np.asarray(labels, dtype=np.int32)
    g = np.asarray(groups)

    splitter = StratifiedGroupKFold(n_splits=5)
    train_idx, val_idx = next(splitter.split(X, y, g))
    X_train, X_val = X[train_idx], X[val_idx]
    y_train, y_val = y[train_idx], y[val_idx]

    candidates = {
        "logistic_regression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=500, class_weight="balanced", random_state=42),
        ),
        "decision_tree": DecisionTreeClassifier(
            max_depth=16, min_samples_leaf=5, class_weight="balanced", random_state=42
        ),
        "hist_gradient_boosting": HistGradientBoostingClassifier(
            max_iter=200, max_depth=10, learning_rate=0.08, random_state=42
        ),
        "random_forest": RandomForestClassifier(
            n_estimators=150, max_depth=24, n_jobs=-1, class_weight="balanced_subsample", random_state=42
        ),
    }

    try:
        import xgboost as xgb  # type: ignore

        candidates["xgboost"] = xgb.XGBClassifier(
            n_estimators=200, max_depth=6, learning_rate=0.08, eval_metric="logloss", random_state=42
        )
    except Exception:
        pass

    results = {}
    best_name = None
    best_score = -1.0

    for name, clf in candidates.items():
        clf.fit(X_train, y_train)
        metrics = _evaluate(clf, X_val, y_val)
        results[name] = metrics
        score = metrics["f1_score"] - 0.5 * metrics["false_positive_rate"]
        if score > best_score:
            best_score = score
            best_name = name

    report = {
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "dataset": str(DATASET_PATH.name),
        "sample_size": int(len(X)),
        "feature_count": int(X.shape[1]),
        "split_sizes": {"train": int(len(X_train)), "validation": int(len(X_val))},
        "selected_model": best_name,
        "models": results,
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = run_benchmark()
    print(json.dumps(summary, indent=2))
