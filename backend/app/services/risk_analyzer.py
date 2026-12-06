# backend/app/services/risk_analyzer.py
"""
V7.4 Risk Analyzer

Diagnostic wrapper around the V7.4 predictor.

NOTE: This module is NOT used in the production API path.
      ``routes.py`` calls ``predict_url()`` directly.
      This file exists as a standalone diagnostic tool for manual testing.

The predictor performs:
    - Random Forest ML prediction
    - Security evidence analysis
    - Trusted-domain safeguard
    - Hybrid final classification

This module keeps a stable analysis API while ensuring that the FINAL
status from V7.4 is used instead of accidentally exposing the ML-only
prediction.
"""

from backend.app.services.predictor import predict_url


# ============================================================
# SAFETY SCORE
# ============================================================

def calculate_safety_score(risk_score):
    """Safety score is the inverse of risk score.

    Example:
        risk = 20  →  safety = 80
    """
    try:
        risk_score = float(risk_score)
    except (TypeError, ValueError):
        risk_score = 0

    risk_score = max(0, min(100, round(risk_score)))
    return 100 - risk_score


# ============================================================
# STATUS NORMALIZATION
# ============================================================

def normalize_status(status):
    """Normalize status returned by the predictor."""
    if status is None:
        return "UNKNOWN"

    status = str(status).strip().upper()
    aliases = {
        "LEGITIMATE": "SAFE",
        "SAFE": "SAFE",
        "SUSPICIOUS": "SUSPICIOUS",
        "PHISHING": "MALICIOUS",
        "MALICIOUS": "MALICIOUS",
        "UNKNOWN": "UNKNOWN",
    }
    return aliases.get(status, status)


# ============================================================
# SCORE NORMALIZATION
# ============================================================

def normalize_score(value):
    """Convert any score into an integer between 0 and 100."""
    try:
        value = float(value)
    except (TypeError, ValueError):
        value = 0
    return int(max(0, min(100, round(value))))


# ============================================================
# PROBABILITY NORMALIZATION
# ============================================================

def normalize_probability(value):
    """Convert probability to a percentage between 0 and 100.

    The predictor already returns percentages, but this helper also safely
    handles values between 0 and 1.
    """
    try:
        value = float(value)
    except (TypeError, ValueError):
        return 0.0

    # If a probability is supplied as 0.0–1.0, convert it to a percentage.
    if 0 <= value <= 1:
        value *= 100

    return round(max(0.0, min(100.0, value)), 2)


# ============================================================
# REASON NORMALIZATION
# ============================================================

def normalize_reasons(reasons):
    """Ensure reasons are always returned as a list of strings."""
    if reasons is None:
        return []

    if not isinstance(reasons, list):
        reasons = [reasons]

    normalized = []
    for reason in reasons:
        if reason is None:
            continue
        reason = str(reason).strip()
        if not reason:
            continue
        if reason not in normalized:
            normalized.append(reason)

    return normalized


# ============================================================
# V7.4 FINAL DECISION
# ============================================================

def get_final_status(result):
    """Obtain the FINAL V7.4 status.

    IMPORTANT:
        The predictor exposes both:
            prediction  → ML-only prediction
            status      → final hybrid V7.4 decision

        The backend must use ``status`` for the final result.

    Example:
        ML prediction = PHISHING
        trusted domain = True
        final status   = SAFE   ← the API must report SAFE
    """
    status = normalize_status(result.get("status"))
    if status in {"SAFE", "SUSPICIOUS", "MALICIOUS"}:
        return status

    # Fallback only when the predictor did not provide a valid final status.
    prediction = normalize_status(result.get("prediction"))
    if prediction in {"SAFE", "SUSPICIOUS", "MALICIOUS"}:
        return prediction

    return "UNKNOWN"


# ============================================================
# ANALYZE URL
# ============================================================

def analyze_url(url: str) -> dict:
    """Analyze a URL using the V7.4 predictor.

    The returned structure remains compatible with the existing backend API
    while exposing V7.4 information.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")

    url = url.strip()
    if not url:
        raise ValueError("URL cannot be empty.")

    result = predict_url(url)

    if not isinstance(result, dict):
        raise ValueError("V7.4 predictor returned invalid data.")

    status = get_final_status(result)
    risk_score = normalize_score(result.get("risk_score", 0))
    # Safety score is always the inverse of risk score for mathematical consistency.
    safety_score = 100 - risk_score
    reasons = normalize_reasons(result.get("reasons", []))

    ml_probability = normalize_probability(
        result.get("ml_phishing_probability")
        or result.get("ml_phishing_probability_percent", 0)
    )
    rf_probability = normalize_probability(
        result.get("rf_phishing_probability_percent")
        or result.get("rf_probability", 0)
    )
    # V7.4 does not use a character model; kept for API compatibility.
    char_probability = normalize_probability(
        result.get("char_phishing_probability_percent", 0)
    )
    security_score = normalize_score(
        result.get("security_evidence_score")
        or result.get("security_score", 0)
    )
    model_version = str(result.get("model_version", "V7.4"))
    model_feature_count = normalize_score(
        result.get("model_feature_count") or result.get("feature_count", 41)
    )
    trusted_domain = bool(result.get("trusted_domain", False))
    trusted_domain_override = bool(result.get("trusted_domain_override", False))
    trusted_registered_domain = result.get("trusted_registered_domain")
    trusted_domain_reason = result.get("trusted_domain_reason")
    structural_danger = bool(result.get("structural_danger", False))

    ml_prediction = normalize_status(
        result.get("ml_prediction") or result.get("prediction")
    )
    ml_risk_level = normalize_status(result.get("ml_risk_level", ml_prediction))
    ml_risk_score = normalize_score(result.get("ml_risk_score", ml_probability))

    final_decision_source = result.get("final_decision_source")
    if not final_decision_source:
        if trusted_domain_override:
            final_decision_source = "trusted_domain_safeguard"
        elif structural_danger:
            final_decision_source = "security_evidence"
        else:
            final_decision_source = "combined_ml_security_policy"

    analysis_engine = result.get(
        "analysis_engine",
        "Rule-Based + Machine Learning + V7.4 Random Forest + Trusted-Domain Safeguard",
    )

    return {
        # Basic
        "url": result.get("url", url),
        "risk_score": risk_score,
        "safety_score": safety_score,
        "status": status,
        # prediction == final status for compatibility with existing consumers.
        "prediction": status,
        "risk_level": status,
        # Reasons
        "reasons": reasons,
        # ML
        "ml_prediction": ml_prediction,
        "ml_prediction_code": result.get(
            "ml_prediction_code", result.get("prediction_code", 0)
        ),
        "ml_risk_score": ml_risk_score,
        "ml_risk_level": ml_risk_level,
        "ml_phishing_probability": ml_probability,
        "ml_phishing_probability_percent": ml_probability,
        "ml_legitimate_probability": round(100 - ml_probability, 2),
        "ml_legitimate_probability_percent": round(100 - ml_probability, 2),
        # Random Forest
        "rf_phishing_probability_percent": rf_probability,
        "rf_probability": rf_probability,
        # Character model (V7.4 compatibility stub)
        "char_phishing_probability_percent": char_probability,
        "char_probability": char_probability,
        # Security
        "security_evidence_score": security_score,
        "security_score": security_score,
        "structural_danger": structural_danger,
        # Features
        "features": result.get("features", {}),
        "ml_features": result.get("ml_features", result.get("features", {})),
        # Trusted domain
        "hostname": result.get("hostname", ""),
        "registered_domain": result.get("registered_domain", ""),
        "trusted_domain": trusted_domain,
        "trusted_domain_override": trusted_domain_override,
        "trusted_registered_domain": trusted_registered_domain,
        "trusted_domain_reason": trusted_domain_reason,
        "trusted_domain_name": result.get(
            "trusted_domain_name", trusted_registered_domain
        ),
        # Model
        "model_version": model_version,
        "model_feature_count": model_feature_count,
        "feature_count": model_feature_count,
        "model_type": result.get("model_type", "RandomForestClassifier"),
        "model": result.get(
            "model",
            {
                "name": "URL Detection Model V7.4",
                "version": "v7.4",
                "feature_count": model_feature_count,
                "rf_weight": 1.0,
                "char_weight": 0.0,
                "malicious_threshold": result.get("malicious_threshold", 0.85),
            },
        ),
        # Final decision
        "final_decision_source": final_decision_source,
        "analysis_engine": analysis_engine,
    }


# ============================================================
# DIRECT TEST
# ============================================================

if __name__ == "__main__":
    test_urls = [
        # Safe
        "https://www.google.com",
        "https://www.wikipedia.org",
        "https://pandas.pydata.org/",
        "https://github.com",
        "https://www.python.org",
        # Suspicious
        "https://example.com/login",
        # Malicious
        "https://google-login-security.com",
        "https://apple-id-verification.com",
        "https://instagram-security-check.com",
        # Structural
        "http://192.168.1.100/login",
    ]

    print()
    print("=" * 75)
    print("V7.4 RISK ANALYZER TEST")
    print("=" * 75)

    for url in test_urls:
        print()
        print("-" * 75)
        print("URL:", url)
        try:
            result = analyze_url(url)
            print("Final Status:   ", result["status"])
            print("Risk Score:     ", result["risk_score"], "/ 100")
            print("Safety Score:   ", result["safety_score"], "/ 100")
            print("ML Phishing %:  ", result["ml_phishing_probability"])
            print("Security Score: ", result["security_evidence_score"])
            print("Trusted Domain: ", result["trusted_domain"])
            print("Structural:     ", result["structural_danger"])
            print("Model:          ", result["model_version"])
            print("Decision Src:   ", result["final_decision_source"])
            print("Reasons:")
            for reason in result["reasons"]:
                print(" -", reason)
        except Exception as error:
            print("ERROR:", error)

    print()
    print("=" * 75)
    print("V7.4 RISK ANALYZER TEST COMPLETED")
    print("=" * 75)
