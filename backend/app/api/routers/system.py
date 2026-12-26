# backend/app/api/routers/system.py
"""System & ML benchmark metrics routes."""

from __future__ import annotations


from fastapi import APIRouter

from backend.app.services.predictor import FEATURE_NAMES, MODEL_PACKAGE, MODEL_SHA256

router = APIRouter(prefix="/system", tags=["System"])


@router.get("/metrics")
def get_model_metrics():
    """Return active model metrics."""
    base_metrics = MODEL_PACKAGE.get("metrics", {})
    return {
        "model_version": MODEL_PACKAGE.get("model_version", "unavailable"),
        "model_type": MODEL_PACKAGE.get("model_type", "RandomForestClassifier"),
        "feature_count": len(FEATURE_NAMES),
        "metrics": {
            k: (float(v) if hasattr(v, "item") else v)
            for k, v in base_metrics.items()
        },
        "model_sha256": MODEL_SHA256,
        "decision_threshold": MODEL_PACKAGE.get("malicious_threshold"),
        "metrics_scope": ("registered_domain_disjoint" if MODEL_PACKAGE.get("evaluation_counts")
                          else "loaded_model_only"),
        "evaluation_counts": MODEL_PACKAGE.get("evaluation_counts"),
        "combination": MODEL_PACKAGE.get("combination"),
    }
