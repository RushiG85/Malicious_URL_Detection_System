"""Score each evidence source once. Scores express severity, not probability."""
from backend.app.config import settings

BANDS = {
    "safe_max_score": 49,
    "suspicious_min_score": 50,
    "suspicious_max_score": 84,
    "malicious_min_score": 85,
    "malicious_max_score": 100,
}


def _normalize_status(value):
    status = str(value or "UNKNOWN").strip().upper()
    if status in {"PHISHING", "DANGEROUS", "UNSAFE"}:
        return "MALICIOUS"
    return "SAFE" if status == "LEGITIMATE" else status


def _clamp_score(value):
    try:
        return max(0, min(100, round(float(value))))
    except (TypeError, ValueError, OverflowError):
        return 0


def _safety_score(risk_score):
    return 100 - _clamp_score(risk_score)


def _build_final_decision(rule_result, ml_result, *, content_score=0, age_delta=0,
                          confirmed=False, reputation_checked=True, html_unavailable=False, uncertain=False,
                          incomplete=False, corroborated_page=False, supported_page=False):
    """Score available evidence first, then apply explicit safety overrides."""
    status = _normalize_status(ml_result.get("status") or rule_result.get("status"))
    if status not in {"SAFE", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"}:
        status = "INCONCLUSIVE"
    source = ml_result.get("final_decision_source", "URL model and rules")
    # The predictor supplies URL-only rules. Never reuse the API's combined
    # security score here, since it already includes HTML and domain age.
    rules = ml_result.get("security_evidence_score", ml_result.get("security_score", 0))
    probability = ml_result.get("ml_phishing_probability", 0)
    trusted = (ml_result.get("trusted_domain_override") and not ml_result.get("structural_danger")
               and status in {"SAFE", "INCONCLUSIVE"} and not confirmed and not corroborated_page)
    # Limit the model's influence on trusted visits without suppressing page evidence.
    signals = {
        "ml": min(probability, 20) if trusted else probability,
        "url_rules": rules * 5,
        "threat": 100 if confirmed else 0,
        "html": content_score * 10,
        "domain_age": age_delta * 25,
    }
    weights = {
        "ml": settings.risk_weight_ml,
        "url_rules": settings.risk_weight_domain,
        "threat": settings.risk_weight_threat,
        "html": settings.risk_weight_html,
        "domain_age": settings.risk_weight_age,
    }
    # Transfer the configured share for this scan only. A match is a completed check.
    if not reputation_checked and not confirmed:
        weights["url_rules"] += weights["threat"]
        weights["threat"] = 0.0
    if html_unavailable and not content_score:
        weights["url_rules"] += weights["html"]
        weights["html"] = 0.0
    total = sum(weights.values())
    points = {k: round(max(0, min(100, value)) * weights[k] / total, 4)
              for k, value in signals.items()}
    evidence = sum(points.values())
    risk = _clamp_score(evidence)
    url_status = status
    if risk >= BANDS["malicious_min_score"]:
        status = "MALICIOUS"
    elif risk >= BANDS["suspicious_min_score"]:
        status = "SUSPICIOUS"
    else:
        status = "SAFE"

    # A score below 50 can still hide a serious warning when external checks
    # are missing. Only corroborated low-risk context may clear a weak alert.
    if confirmed or corroborated_page or url_status == "MALICIOUS":
        status = "MALICIOUS"
        if confirmed:
            source = "Confirmed threat"
        elif corroborated_page:
            source = "Sensitive form, brand impersonation and model agreement"
        risk = max(92 if confirmed else 85, risk)
    elif content_score >= 5 or (age_delta >= 4 and content_score >= 2):
        if status != "MALICIOUS":
            status, source = "SUSPICIOUS", "Page and domain evidence"
            risk = max(risk, min(84, 50 + content_score + age_delta))
    elif url_status == "SUSPICIOUS" and status == "SAFE":
        if (supported_page and not incomplete and not uncertain and probability < 85
                and rules < 3 and not ml_result.get("structural_danger")):
            source = "Low combined evidence on an inspected informational page"
        else:
            status, source = "SUSPICIOUS", "URL warning retained despite low combined score"
            risk = 50
    elif url_status == "INCONCLUSIVE" or (status == "SAFE" and (uncertain or incomplete)):
        status = "INCONCLUSIVE"
        source = "Incomplete checks" if incomplete else "Uncertain prediction"
    elif status != url_status:
        source = "Combined evidence"
    if trusted and status in {"SAFE", "INCONCLUSIVE"}:
        risk = min(risk, 20)
    return {
        "status": status,
        "risk_score": risk,
        "safety_score": _safety_score(risk),
        "decision_source": source,
        "risk_components": points,
        "risk_weights_pct": {k: round(100 * w / total, 4) for k, w in weights.items()},
        "weighted_evidence": round(evidence, 2),
    }
