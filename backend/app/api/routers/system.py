# backend/app/api/routers/system.py
"""System & ML benchmark metrics routes."""

from __future__ import annotations

import json
from pathlib import Path

from fastapi import APIRouter

from backend.app.services.predictor import FEATURE_NAMES, MODEL_PACKAGE

router = APIRouter(prefix="/system", tags=["System"])


@router.get("/metrics")
def get_model_metrics():
    """Return active model metrics plus any saved benchmark evaluation report."""
    base_metrics = MODEL_PACKAGE.get("metrics", {})
    eval_path = Path(__file__).resolve().parents[4] / "ml" / "saved_models" / "evaluation_report.json"
    benchmark = None
    if eval_path.exists():
        try:
            benchmark = json.loads(eval_path.read_text(encoding="utf-8"))
        except Exception:
            benchmark = None
    return {
        "model_version": MODEL_PACKAGE.get("model_version", "V7.4"),
        "model_type": MODEL_PACKAGE.get("model_type", "RandomForestClassifier"),
        "feature_count": len(FEATURE_NAMES),
        "metrics": {
            k: (float(v) if hasattr(v, "item") else v)
            for k, v in base_metrics.items()
        },
        "benchmark": benchmark,
    }
