# backend/app/services/explainer.py
"""
On-Demand Explainable AI & Confidence Assessment Module.

Provides per-feature attributions for the V1.0 RandomForestClassifier:
- Uses shap.TreeExplainer when `shap` is installed.
- Falls back to deterministic signed tree-importance attribution using the
  model's learned feature importances and benign-vs-suspicious feature direction.
- Includes explicit model-explanation limitations.
"""

from __future__ import annotations

from typing import Any, Dict, List, Optional

import numpy as np

FEATURE_DESCRIPTIONS: Dict[str, str] = {
    "hostname_length": "Total length of the URL hostname",
    "domain_name_length": "Length of the primary domain label",
    "number_of_subdomains": "Count of subdomain levels",
    "number_of_domain_dots": "Number of dots in the hostname",
    "domain_hyphen_count": "Number of hyphens in the hostname",
    "domain_digit_count": "Number of digits in the hostname",
    "domain_letter_count": "Number of letters in the hostname",
    "domain_special_chars": "Special characters inside the hostname",
    "domain_digits_ratio": "Proportion of digits in the hostname",
    "domain_letters_ratio": "Proportion of letters in the hostname",
    "domain_entropy": "Shannon entropy (randomness) of the hostname",
    "path_length": "Total character length of the URL path",
    "path_depth": "Directory depth of the URL path",
    "path_keyword_count": "Phishing/auth keywords found in the path",
    "path_entropy": "Shannon entropy of the URL path",
    "suspicious_keyword_count": "Total suspicious security keywords in URL",
    "domain_suspicious_keyword_count": "Suspicious keywords embedded in the hostname",
    "is_domain_ip": "Hostname is a raw IP address instead of a domain",
    "has_punycode_domain": "Hostname contains Punycode (xn--) encoding",
    "has_suspicious_tld": "Top-level domain is frequently abused in phishing",
    "brand_count": "Number of recognized brand names in URL",
    "brand_in_subdomain": "Known brand name appears in a subdomain",
    "repeated_domain_characters": "Repeated character patterns in hostname",
    "has_at_symbol": "URL contains '@' authority obfuscation",
    "has_encoded_characters": "Percent-encoded characters in URL",
    "has_double_slash_in_path": "Double-slash redirect pattern inside path",
    "has_custom_port": "URL specifies a non-standard port",
    "has_query": "URL includes query parameters",
    "has_fragment": "URL includes a fragment (#)",
    "has_javascript": "URL uses a javascript: scheme",
    "has_data_scheme": "URL uses a data: scheme",
    "url_length": "Total length of the full URL",
    "is_long_hostname": "Hostname exceeds normal length threshold",
    "is_long_path": "Path exceeds normal length threshold",
    "hostname_label_count": "Number of dot-separated hostname labels",
    "max_hostname_label_length": "Longest single label in the hostname",
    "domain_hyphen_ratio": "Ratio of hyphens to hostname length",
    "domain_digit_ratio": "Ratio of digits to hostname length",
    "path_keyword_ratio": "Density of suspicious keywords in path",
    "brand_impersonation": "Known brand impersonation outside official domain",
    "suspicious_domain_structure": "Composite structural anomaly flag",
}

# Features where higher values generally decrease phishing risk
_BENIGN_INDICATORS = {
    "domain_letters_ratio",
    "domain_letter_count",
}

LIMITATIONS = [
    "Feature attributions show statistical contributions to the ML score, not causal proof of malicious intent.",
    "Lexical URL features alone do not inspect hosted page content unless Deep Page Inspection is enabled.",
    "False positives or false negatives can occur on novel legitimate patterns or compromised trusted domains.",
]


def compute_confidence_assessment(
    ml_prob_percent: float,
    security_evidence: int,
    trusted_domain_override: bool,
    confirmed_threat: bool,
    threshold: float = 0.40,
) -> Dict[str, Any]:
    """Evaluate prediction confidence and flag borderline / uncertain outputs."""
    prob = max(0.0, min(1.0, float(ml_prob_percent) / 100.0))
    # Normalized margin from the model's own binary decision boundary.
    scale = threshold if prob < threshold else 1 - threshold
    distance = abs(prob - threshold) / scale if scale > 0 else 0.0

    if confirmed_threat or trusted_domain_override:
        confidence_level = "HIGH"
        uncertain = False
    elif 0.35 <= prob <= 0.65 and security_evidence < 5:
        confidence_level = "LOW (INCONCLUSIVE BAND)"
        uncertain = True
    elif distance >= 0.60 or security_evidence >= 8:
        confidence_level = "HIGH"
        uncertain = False
    else:
        confidence_level = "MEDIUM"
        uncertain = False

    return {
        "model_confidence": round(distance * 100.0, 1),
        "confidence_level": confidence_level,
        "uncertain_prediction": uncertain,
    }


def _detect_model_type(model: Any) -> str:
    """Return a short model type string for display and branch selection."""
    cls_name = type(model).__name__
    module = getattr(type(model), "__module__", "") or ""
    if "xgboost" in module.lower() or "XGB" in cls_name:
        return "xgboost"
    if "lightgbm" in module.lower() or "LGB" in cls_name:
        return "lightgbm"
    if "RandomForest" in cls_name:
        return "random_forest"
    if "GradientBoosting" in cls_name or "HistGradient" in cls_name:
        return "gradient_boosting"
    return "unknown"


def forest_path_contributions(model, row):
    """Average parent-to-child changes in positive probability along visited paths."""
    baseline = 0.0
    impact = np.zeros(row.shape[1], dtype=float)
    for estimator in model.estimators_:
        tree = estimator.tree_
        nodes = estimator.decision_path(row).indices
        counts = tree.value[nodes, 0, :]
        probabilities = counts[:, 1] / counts.sum(axis=1)
        baseline += probabilities[0]
        np.add.at(impact, tree.feature[nodes[:-1]], np.diff(probabilities))
    size = len(model.estimators_)
    return baseline / size, impact / size


def compute_feature_explanation(
    model: Any,
    feature_names: List[str],
    feature_values: Dict[str, Any],
    prob_percent: float,
    top_k: int = 6,
    background_sample: Optional[np.ndarray] = None,
) -> Dict[str, Any]:
    """Compute per-feature attribution.

    Priority chain:
      1. XGBoost native pred_contribs  (fastest, exact, no extra library)
      2. shap.TreeExplainer            (accurate for RF, GBM)
      3. RF signed-importance fallback (zero extra deps)
    """
    if model is None:
        return {"method": "unavailable", "model_type": "unavailable", "base_value": None,
                "prediction_probability": None, "top_risk_increasing": [], "top_risk_decreasing": [],
                "limitations": ["Numeric model attribution is unavailable."]}
    vector = [float(feature_values.get(name, 0.0) or 0.0) for name in feature_names]
    x_arr = np.asarray([vector], dtype=np.float32)
    prob = max(0.0, min(1.0, float(prob_percent) / 100.0))

    model_type = _detect_model_type(model)
    method = "random_forest_importance_attribution"
    base_value = 0.5
    shap_vals: np.ndarray

    # ------------------------------------------------------------------
    # Branch 1: XGBoost native pred_contribs (fastest exact TreeSHAP)
    # ------------------------------------------------------------------
    if model_type == "xgboost":
        try:
            import xgboost as xgb  # type: ignore

            booster = model.get_booster() if hasattr(model, "get_booster") else model
            dmat = xgb.DMatrix(x_arr, feature_names=feature_names)
            # pred_contribs returns shape (n_samples, n_features + 1); last col = bias
            contribs = booster.predict(dmat, pred_contribs=True)
            shap_vals = np.asarray(contribs[0, :-1], dtype=float)
            base_value = float(contribs[0, -1])
            method = "xgboost.pred_contribs"
        except Exception:
            pass  # fall through to shap branch

    # ------------------------------------------------------------------
    # Branch 2: shap.TreeExplainer (works for RF, GBM, XGBoost)
    # ------------------------------------------------------------------
    if method == "random_forest_importance_attribution":
        try:
            import shap  # type: ignore

            # Use background_sample from model artifact when available
            # (gives more stable reference distribution for RF)
            if background_sample is not None and len(background_sample) > 0:
                explainer = shap.TreeExplainer(model, data=background_sample)
            else:
                explainer = shap.TreeExplainer(model)

            sv = explainer.shap_values(x_arr)
            if isinstance(sv, list):
                shap_vals = np.asarray(sv[1][0], dtype=float)
                ev = explainer.expected_value
                base_value = float(ev[1] if isinstance(ev, (list, np.ndarray)) else ev)
            elif hasattr(sv, "ndim") and sv.ndim == 3:
                shap_vals = np.asarray(sv[0, :, 1], dtype=float)
                ev = explainer.expected_value
                base_value = float(ev[1] if isinstance(ev, (list, np.ndarray)) else ev)
            else:
                shap_vals = np.asarray(sv[0], dtype=float)
                ev = explainer.expected_value
                base_value = float(ev[0] if isinstance(ev, (list, np.ndarray)) else ev)
            method = "shap.TreeExplainer"
        except Exception:
            pass  # fall through to RF fallback

    # ------------------------------------------------------------------
    if (method == "random_forest_importance_attribution"
            and hasattr(model, "estimators_") and len(getattr(model, "classes_", ())) == 2
            and hasattr(model.estimators_[0], "tree_")):
        base_value, shap_vals = forest_path_contributions(model, x_arr)
        method = "random_forest_path_contributions"

    # Branch 3: RF signed-importance fallback (zero extra deps)
    # ------------------------------------------------------------------
    if method == "random_forest_importance_attribution":
        importances = np.asarray(
            getattr(model, "feature_importances_", np.zeros(len(feature_names))),
            dtype=float,
        )
        raw_vals = np.asarray(vector, dtype=float)
        signed = np.zeros(len(feature_names), dtype=float)
        for idx, name in enumerate(feature_names):
            val = raw_vals[idx]
            imp = importances[idx] if idx < len(importances) else 0.0
            if imp <= 0:
                continue
            if name in _BENIGN_INDICATORS:
                signed[idx] = -imp * (1.0 if val >= 0.5 else -0.5)
            else:
                if val > 0:
                    magnitude = min(2.0, 0.5 + np.log1p(val) * 0.4)
                    signed[idx] = imp * magnitude * (1.0 if prob >= 0.35 else 0.4)
                else:
                    signed[idx] = -imp * 0.35
        shap_vals = signed

    contributions = []
    for idx, fname in enumerate(feature_names):
        impact = round(float(shap_vals[idx]), 4)
        if impact > 0.005:
            direction = "risk_increasing"
        elif impact < -0.005:
            direction = "risk_decreasing"
        else:
            direction = "neutral"

        contributions.append({
            "feature": fname,
            "description": FEATURE_DESCRIPTIONS.get(fname, fname.replace("_", " ").capitalize()),
            "value": round(float(vector[idx]), 4),
            "impact": impact,
            "direction": direction,
        })

    top_risk_increasing = sorted(
        [c for c in contributions if c["direction"] == "risk_increasing"],
        key=lambda c: c["impact"],
        reverse=True,
    )[:top_k]

    top_risk_decreasing = sorted(
        [c for c in contributions if c["direction"] == "risk_decreasing"],
        key=lambda c: c["impact"],
    )[:top_k]

    return {
        "method": method,
        "model_type": model_type,
        "base_value": round(base_value, 4),
        "prediction_probability": round(prob, 4),
        "top_risk_increasing": top_risk_increasing,
        "top_risk_decreasing": top_risk_decreasing,
        "limitations": [*LIMITATIONS, "Attribution covers one numeric model only. Other models, calibration and policy are excluded."],
    }
