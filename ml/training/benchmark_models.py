# ml/training/benchmark_models.py
"""
Multi-Model Benchmark & Evaluation Report Generator.

Compares Logistic Regression, Decision Tree, HistGradientBoosting,
Random Forest, and XGBoost on a domain-grouped 70/15/15 train/val/holdout
split of the 42-feature URL dataset, saving results to:
    ml/saved_models/evaluation_report.json

Split strategy:
  1. GroupShuffleSplit (15%) → true holdout (never seen during model selection)
  2. StratifiedGroupKFold (5-fold) on remaining 85% → first fold = train/val

Model selection criterion: val_f1 − 0.5 × val_fpr  (penalises false positives)
Final honest metrics are reported on the held-out test set.
"""

from __future__ import annotations

import json
import sys
import warnings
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
from sklearn.model_selection import GroupShuffleSplit, StratifiedGroupKFold
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.tree import DecisionTreeClassifier

try:
    import xgboost as xgb  # type: ignore
    _XGB_AVAILABLE = True
except ImportError:
    _XGB_AVAILABLE = False
    warnings.warn(
        "xgboost not installed — run `pip install xgboost` to include it in the benchmark.",
        UserWarning,
        stacklevel=1,
    )

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from backend.app.services.url_features_v6 import extract_url_features

DATASET_PATH = PROJECT_ROOT / "ml" / "dataset" / "prepared" / "training_urls_v3.csv"
REPORT_PATH  = PROJECT_ROOT / "ml" / "saved_models" / "evaluation_report.json"


def _extract_group_domain(url: str) -> str:
    try:
        host = (urlsplit(str(url)).hostname or "").lower().strip(".")
        parts = host.split(".")
        return ".".join(parts[-2:]) if len(parts) >= 2 else (host or "unknown")
    except Exception:
        return "unknown"


def _evaluate(model, X: np.ndarray, y: np.ndarray) -> dict:
    probs = model.predict_proba(X)[:, 1]
    preds = (probs >= 0.5).astype(int)
    tn, fp, fn, tp = confusion_matrix(y, preds, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0
    fnr = fn / (fn + tp) if (fn + tp) > 0 else 0.0
    return {
        "accuracy":           round(float(accuracy_score(y, preds)), 4),
        "precision":          round(float(precision_score(y, preds, zero_division=0)), 4),
        "recall":             round(float(recall_score(y, preds, zero_division=0)), 4),
        "f1_score":           round(float(f1_score(y, preds, zero_division=0)), 4),
        "roc_auc":            round(float(roc_auc_score(y, probs)), 4),
        "false_positive_rate": round(float(fpr), 4),
        "false_negative_rate": round(float(fnr), 4),
        "confusion_matrix":   {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
    }


def run_benchmark(sample_size: int = 25000) -> dict:
    if not DATASET_PATH.exists():
        raise FileNotFoundError(f"Dataset not found: {DATASET_PATH}")

    # ── Load & deduplicate ──────────────────────────────────────────────────
    df = pd.read_csv(DATASET_PATH)
    url_col   = "url"   if "url"   in df.columns else df.columns[0]
    label_col = "label" if "label" in df.columns else ("target" if "target" in df.columns else df.columns[1])
    df = df[[url_col, label_col]].dropna().drop_duplicates(subset=[url_col])

    if len(df) > sample_size:
        df = df.sample(n=sample_size, random_state=42).reset_index(drop=True)

    # ── Feature extraction ──────────────────────────────────────────────────
    feature_rows, labels, groups = [], [], []
    feature_names = None

    for row in df.itertuples(index=False):
        url   = str(row[0]).strip()
        label = int(row[1])
        feats = extract_url_features(url)
        if feature_names is None:
            feature_names = list(feats.keys())
        feature_rows.append([float(feats[k]) for k in feature_names])
        labels.append(label)
        groups.append(_extract_group_domain(url))

    X = np.asarray(feature_rows, dtype=np.float32)
    y = np.asarray(labels,       dtype=np.int32)
    g = np.asarray(groups)

    # ── 3-way split: holdout 15% → then train/val from the rest ────────────
    # Step 1: reserve holdout (15%) — never touched during model selection
    gss = GroupShuffleSplit(n_splits=1, test_size=0.15, random_state=42)
    dev_idx, holdout_idx = next(gss.split(X, y, g))
    X_dev, y_dev, g_dev = X[dev_idx], y[dev_idx], g[dev_idx]
    X_holdout, y_holdout = X[holdout_idx], y[holdout_idx]

    # Step 2: train/val split on the remaining 85%
    splitter = StratifiedGroupKFold(n_splits=5)
    train_idx, val_idx = next(splitter.split(X_dev, y_dev, g_dev))
    X_train, X_val = X_dev[train_idx], X_dev[val_idx]
    y_train, y_val = y_dev[train_idx], y_dev[val_idx]

    # ── Model candidates ────────────────────────────────────────────────────
    candidates: dict = {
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

    if _XGB_AVAILABLE:
        candidates["xgboost"] = xgb.XGBClassifier(
            n_estimators=200, max_depth=5, learning_rate=0.08,
            subsample=0.9, colsample_bytree=0.9,
            eval_metric="logloss", random_state=42,
            use_label_encoder=False,
        )

    # ── Train, select on validation, evaluate on holdout ───────────────────
    val_results      = {}
    holdout_results  = {}
    best_name        = None
    best_val_score   = -1.0
    trained_models   = {}

    for name, clf in candidates.items():
        clf.fit(X_train, y_train)
        trained_models[name] = clf

        val_m  = _evaluate(clf, X_val, y_val)
        val_results[name] = val_m

        # Selection criterion: F1 − 0.5 × FPR (penalise false positives)
        sel_score = val_m["f1_score"] - 0.5 * val_m["false_positive_rate"]
        if sel_score > best_val_score:
            best_val_score = sel_score
            best_name = name

    # Evaluate all models on holdout (honest generalization metrics)
    for name, clf in trained_models.items():
        holdout_results[name] = _evaluate(clf, X_holdout, y_holdout)

    # ── Overfitting check ───────────────────────────────────────────────────
    if best_name:
        val_f1     = val_results[best_name]["f1_score"]
        holdout_f1 = holdout_results[best_name]["f1_score"]
        gap = val_f1 - holdout_f1
        if gap > 0.10:
            warnings.warn(
                f"⚠ Overfitting detected: {best_name} val_F1={val_f1:.4f} "
                f"holdout_F1={holdout_f1:.4f} (gap={gap:.4f} > 0.10). "
                f"Consider reducing model complexity or adding more data.",
                UserWarning,
                stacklevel=1,
            )

    # ── Calibrated thresholds from validation probabilities ────────────────
    best_model  = trained_models[best_name]
    val_probs   = best_model.predict_proba(X_val)[:, 1] * 100.0
    calibrated_thresholds = {
        "safe_max":           49,
        "suspicious_max":     84,
        "malicious_min":      85,
        "uncertain_prob_low":  0.35,
        "uncertain_prob_high": 0.65,
        "validation_p10_score": round(float(np.percentile(val_probs, 10)),  2),
        "validation_p50_score": round(float(np.percentile(val_probs, 50)),  2),
        "validation_p90_score": round(float(np.percentile(val_probs, 90)),  2),
    }

    # ── Limitations ─────────────────────────────────────────────────────────
    limitations = [
        "Model evaluates URL structure and lexical signals only — not live page DOM or JavaScript execution.",
        "Training dataset may not represent the full diversity of real-world phishing campaigns.",
        "Very new phishing domains or novel obfuscation techniques may evade detection until retrain.",
        "Short URL resolution is handled by the rule engine, not the ML model.",
        "Model performance may degrade if deployed against a significantly different URL distribution.",
    ]

    # ── Build report ────────────────────────────────────────────────────────
    report = {
        "generated_at":   datetime.now(timezone.utc).isoformat(),
        "dataset":         str(DATASET_PATH.name),
        "sample_size":     int(len(X)),
        "feature_count":   int(X.shape[1]),
        "split_sizes": {
            "train":        int(len(X_train)),
            "validation":   int(len(X_val)),
            "holdout_test": int(len(X_holdout)),
        },
        "selected_model":          best_name,
        "models_validation":       val_results,
        "models_holdout":          holdout_results,
        # Legacy key kept for backward compatibility with old report readers
        "models":                  val_results,
        "calibrated_thresholds":   calibrated_thresholds,
        "limitations":             limitations,
    }

    REPORT_PATH.parent.mkdir(parents=True, exist_ok=True)
    REPORT_PATH.write_text(json.dumps(report, indent=2), encoding="utf-8")
    return report


if __name__ == "__main__":
    summary = run_benchmark()
    # Print a compact summary instead of the full JSON
    print(f"\n{'='*60}")
    print(f"  Selected model : {summary['selected_model']}")
    print(f"  Feature count  : {summary['feature_count']}")
    print(f"  Train / Val / Holdout : "
          f"{summary['split_sizes']['train']} / "
          f"{summary['split_sizes']['validation']} / "
          f"{summary['split_sizes']['holdout_test']}")
    best = summary["selected_model"]
    v = summary["models_validation"][best]
    h = summary["models_holdout"][best]
    print(f"\n  {best} (selected model)")
    print(f"    Validation  — F1: {v['f1_score']:.4f}  Accuracy: {v['accuracy']:.4f}  FPR: {v['false_positive_rate']:.4f}")
    print(f"    Holdout     — F1: {h['f1_score']:.4f}  Accuracy: {h['accuracy']:.4f}  FPR: {h['false_positive_rate']:.4f}")
    gap = v['f1_score'] - h['f1_score']
    print(f"    Val→Holdout gap: {gap:+.4f}{'  ⚠ overfitting' if gap > 0.10 else '  ✓ ok'}")
    print(f"{'='*60}\n")
    print(f"Full report saved to: {REPORT_PATH}")
