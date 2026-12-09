# backend/app/api/routes.py
"""
API route handlers for the Malicious URL Detection backend.

Endpoints:
    POST /api/analyze              — Full hybrid ML + rule-based URL analysis (async)
    POST /api/scan                 — Lightweight scan (predictor only, saves to DB)
    GET  /api/history              — Paginated scan history
    GET  /api/statistics           — Aggregate scan counts
    DELETE /api/history            — Clear all scan history
    POST /api/feedback             — User false-positive / false-negative report
    POST /api/admin/trusted-domains — Add a domain to the trusted list at runtime
    GET  /api/admin/reload-domains  — Reload trusted_domains.txt without restart
"""

import asyncio
import logging
import re
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache

from fastapi import APIRouter, HTTPException, Request
from pydantic import BaseModel, Field

from backend.app.api.routers.admin import (
    AddTrustedDomainRequest,
    add_trusted_domain,
    reload_trusted_domains_endpoint,
    router as admin_router,
)
from backend.app.api.routers.auth import auth_router, prefs_router
from backend.app.api.routers.feedback import (
    FeedbackRequest,
    router as feedback_router,
    submit_feedback,
)
from backend.app.api.routers.history import (
    delete_scan_history,
    delete_single_scan,
    download_scan_pdf_report,
    router as history_router,
    scan_history,
    scan_statistics,
)
from backend.app.api.routers.system import get_model_metrics, router as system_router
from backend.app.core.limiter import limiter
from backend.app.database.db import sanitize_url_for_storage, save_scan
from backend.app.services.domain_intel import fetch_domain_intelligence_async
from backend.app.services.explainer import (
    compute_confidence_assessment,
    compute_feature_explanation,
)
from backend.app.services.predictor import (
    BACKGROUND_SAMPLE,
    DECISION_THRESHOLDS,
    FEATURE_NAMES,
    RF_MODEL,
    predict_url,
)
from backend.app.services.threat_intel import (
    check_google_safe_browsing,
    check_urlhaus,
    domain_age_risk,
    get_domain_age_days,
    resolve_short_url,
)

logger = logging.getLogger("url_detection.api")

router = APIRouter()

# Thread-pool for running blocking I/O (WHOIS, Safe Browsing HTTP) concurrently
# with the synchronous ML prediction without blocking the event loop.
_io_executor = ThreadPoolExecutor(max_workers=4, thread_name_prefix="threat_intel")


# ---------------------------------------------------------------------------
# Request / Response models
# ---------------------------------------------------------------------------

class URLRequest(BaseModel):
    url: str = Field(..., min_length=1, max_length=2048, description="URL to analyze")
    fetch_content: bool = Field(
        default=False,
        description=(
            "When true, fetch the page HTML and inspect it for phishing signals "
            "(password fields, cross-domain form actions, obfuscated JS, etc.). "
            "Adds ~1-3 seconds to the response time."
        ),
    )
    include_explanation: bool = Field(
        default=False,
        description="When true, compute per-feature Explainable AI attributions.",
    )
    include_domain_intel: bool = Field(
        default=False,
        description="When true, fetch live RDAP, DNS, and TLS certificate metadata.",
    )
    save_to_history: bool = Field(
        default=True,
        description="When false (e.g. link-hover previews), skip persisting to scan_history.",
    )
    allow_inconclusive: bool = Field(
        default=True,
        description="When true, borderline uncertain predictions return INCONCLUSIVE instead of assuming SAFE.",
    )


# ---------------------------------------------------------------------------
# LRU result cache
# ---------------------------------------------------------------------------
# Cache predict_url() results for up to 512 unique URLs.
# This prevents redundant ML inference when the Chrome extension rescans
# the same homepage on every tab focus (which is very common).
# Cache is process-local and invalidated on server restart.

@lru_cache(maxsize=512)
def _cached_predict(url: str) -> dict:
    """Thin wrapper around predict_url so lru_cache can key on the URL string."""
    return predict_url(url)


# ---------------------------------------------------------------------------
# Page content inspector
# ---------------------------------------------------------------------------

# Phishing-related brand names to detect in page titles
_CONTENT_BRANDS = {
    "paypal", "google", "microsoft", "apple", "amazon", "facebook",
    "instagram", "netflix", "bank", "chase", "wellsfargo", "citibank",
    "hsbc", "linkedin", "twitter", "dropbox", "docusign", "outlook",
    "office365", "icloud", "steam", "razorpay", "paytm", "phonepe",
}


def _inspect_page_content(url: str, registered_domain: str) -> tuple[int, list[str]]:
    """Fetch the page HTML and scan for phishing signals.

    Returns (score_delta, reasons) where score_delta is added to the
    security evidence score.  Errors are silently ignored — the main
    pipeline is unaffected if the fetch fails.

    Checks performed:
      1. Password input field present
      2. Form action points to a different domain (cross-domain POST)
      3. Hidden iframe present
      4. Obfuscated JavaScript (eval, atob, unescape, fromCharCode)
      5. Page title contains a known brand name while the domain does not

    Hard limits:
      - 3-second total timeout
      - Response body truncated to 50 KB
    """
    score = 0
    reasons: list[str] = []

    try:
        import httpx
        from urllib.parse import urlsplit

        with httpx.Client(timeout=3.0, follow_redirects=True, verify=False) as client:
            resp = client.get(url, headers={"User-Agent": "Mozilla/5.0"})

        # Truncate to 50 KB to avoid processing huge pages
        raw = resp.text[:51200]
        html = raw.lower()

        # 1. Password input field
        if re.search(r'<input[^>]+type\s*=\s*["\']?password', html):
            score += 2
            reasons.append("Page contains a password input field")

        # 2. Cross-domain form action
        form_actions = re.findall(r'<form[^>]+action\s*=\s*["\']([^"\'>\s]+)', html)
        for action in form_actions:
            action = action.strip()
            if action.startswith("http://") or action.startswith("https://"):
                try:
                    action_host = (urlsplit(action).hostname or "").lower()
                    # derive registered domain of the form target (simple 2-label)
                    action_parts = action_host.rstrip(".").split(".")
                    action_reg = ".".join(action_parts[-2:]) if len(action_parts) >= 2 else action_host
                    if action_reg and action_reg != registered_domain:
                        score += 4
                        reasons.append(
                            f"Form submits to a different domain ({action_reg}) "
                            "than the page domain — common phishing pattern"
                        )
                        break
                except Exception:
                    pass

        # 3. Hidden iframe
        if re.search(r'<iframe[^>]+(width\s*=\s*["\']?0|height\s*=\s*["\']?0|display\s*:\s*none)', html):
            score += 2
            reasons.append("Page contains a hidden iframe")

        # 4. Obfuscated JavaScript
        obfuscation_hits = sum([
            1 if "eval(" in html else 0,
            1 if "atob(" in html else 0,
            1 if "unescape(" in html else 0,
            1 if "fromcharcode(" in html else 0,
        ])
        if obfuscation_hits >= 2:
            score += 3
            reasons.append("Page contains multiple obfuscated JavaScript patterns")
        elif obfuscation_hits == 1:
            score += 1
            reasons.append("Page contains obfuscated JavaScript")

        # 5. Brand name in title but domain is not that brand
        title_match = re.search(r"<title[^>]*>(.*?)</title>", html, re.DOTALL)
        if title_match:
            title_text = title_match.group(1).lower()
            for brand in _CONTENT_BRANDS:
                if brand in title_text and brand not in registered_domain:
                    score += 3
                    reasons.append(
                        f"Page title references '{brand}' but the domain is not {brand}.com"
                    )
                    break

    except Exception as exc:
        logger.debug("Page content inspection failed for %r: %s", url, exc)

    return (min(score, 10), reasons)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

def _normalize_status(value) -> str:
    """Map any status/prediction value to one of SAFE / SUSPICIOUS / MALICIOUS / INCONCLUSIVE / UNKNOWN."""
    if value is None:
        return "UNKNOWN"
    s = str(value).strip().upper()
    if s in ("PHISHING", "DANGEROUS", "UNSAFE"):
        return "MALICIOUS"
    if s == "LEGITIMATE":
        return "SAFE"
    return s


def _clamp_score(value) -> int:
    """Clamp a numeric value to the integer range [0, 100]."""
    try:
        value = float(value)
    except (TypeError, ValueError):
        value = 0.0
    return int(max(0.0, min(100.0, round(value))))


def _safety_score(risk_score) -> int:
    """Safety score is the arithmetic inverse of risk score."""
    return _clamp_score(100 - _clamp_score(risk_score))


def _build_final_decision(rule_result: dict, ml_result: dict) -> dict:
    """
    Derive the authoritative final classification from the V7.4 predictor output.

    The predictor already combines ML, feature rules, and trusted-domain logic.
    This function enforces that the risk score stays inside the correct band for
    each status and assembles the common decision fields.
    """
    _VALID_STATUSES = {"SAFE", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE"}

    status = _normalize_status(
        ml_result.get("status")
        or ml_result.get("final_status")
        or ml_result.get("prediction")
        or "UNKNOWN"
    )
    if status not in _VALID_STATUSES:
        status = _normalize_status(rule_result.get("status", "SUSPICIOUS"))
    if status not in _VALID_STATUSES:
        status = "SUSPICIOUS"

    risk = _clamp_score(ml_result.get("risk_score", rule_result.get("risk_score", 50)))
    thr = DECISION_THRESHOLDS
    if status == "SAFE":
        risk = min(risk, thr["safe_max_score"])
    elif status == "SUSPICIOUS":
        risk = max(thr["suspicious_min_score"], min(thr["suspicious_max_score"], risk))
    elif status == "INCONCLUSIVE":
        # INCONCLUSIVE sits in 40–55 — uncertain, not clean, not flagged
        risk = max(40, min(55, risk))
    else:
        risk = max(thr["malicious_min_score"], min(thr["malicious_max_score"], risk))

    return {
        "status": status,
        "risk_score": risk,
        "safety_score": _safety_score(risk),
        "decision_source": str(ml_result.get("final_decision_source", "V7.4 Unified Predictor")),
    }


# ---------------------------------------------------------------------------
# POST /api/analyze — full hybrid analysis
# ---------------------------------------------------------------------------

@router.post("/analyze")
@limiter.limit("60/minute")
async def analyze_url_endpoint(request: Request, url_request: URLRequest):
    """
    Analyze a URL using the full V7.4 hybrid pipeline.

    Runs ML prediction, Google Safe Browsing lookup, and WHOIS domain-age
    check concurrently via asyncio.gather() so external I/O does not block
    the ML inference.  All operations use a thread-pool executor because
    the underlying libraries are synchronous.

    Optional: pass fetch_content=true to also inspect the page HTML for
    phishing signals (password fields, cross-domain forms, obfuscated JS).

    If the URL is a known shortener (bit.ly, tinyurl, etc.) the redirect
    chain is resolved first and the final destination URL is analyzed.

    Returns a rich response including ML probability, security evidence score,
    trusted-domain information, structural danger flags, and human-readable reasons.
    The result is saved to the scan-history database.
    """
    try:
        submitted_url = url_request.url.strip()
        if not submitted_url:
            raise ValueError("URL cannot be empty.")

        loop = asyncio.get_event_loop()

        # --- Step 1: Resolve URL shorteners BEFORE analysis ---
        resolved_url = await loop.run_in_executor(
            _io_executor, resolve_short_url, submitted_url
        )
        was_shortened = resolved_url != submitted_url
        analysis_url = resolved_url  # analyze the final destination

        t0 = time.monotonic()
        # --- Step 2: Run ML prediction + threat-intel enrichment concurrently ---
        # Domain intel now uses its own async gather (DNS+TLS+RDAP in parallel),
        # so we await it directly instead of pushing it into the thread-pool.
        domain_intel_coro = (
            fetch_domain_intelligence_async(analysis_url)
            if url_request.include_domain_intel
            else asyncio.sleep(0, result=None)
        )
        ml_result, gsb_result, urlhaus_result, domain_age, domain_intel = await asyncio.gather(
            loop.run_in_executor(_io_executor, _cached_predict, analysis_url),
            loop.run_in_executor(_io_executor, check_google_safe_browsing, analysis_url),
            loop.run_in_executor(_io_executor, check_urlhaus, analysis_url),
            loop.run_in_executor(_io_executor, get_domain_age_days, analysis_url),
            domain_intel_coro,
        )
        elapsed_ms = round((time.monotonic() - t0) * 1000)

        if not isinstance(ml_result, dict):
            raise ValueError("The URL predictor returned invalid data.")

        logger.info(
            "analyzed url=%r status=%s risk=%s elapsed_ms=%d",
            submitted_url,
            ml_result.get("status", "UNKNOWN"),
            ml_result.get("risk_score", 0),
            elapsed_ms,
        )

        # Build a legacy-compatible rule_result alias (the predictor is authoritative).
        url = str(ml_result.get("url") or submitted_url)
        rule_result = {
            "url": url,
            "status": ml_result.get("status", "UNKNOWN"),
            "risk_score": ml_result.get("risk_score", 0),
            "safety_score": ml_result.get("safety_score", 100),
            "reasons": ml_result.get("reasons", []),
        }

        # Reasons list — ensure it is a list of strings.
        reasons = rule_result.get("reasons", [])
        reasons = list(reasons) if isinstance(reasons, list) else [str(reasons)]

        # ML prediction and probabilities.
        ml_prediction = _normalize_status(
            ml_result.get("prediction") or ml_result.get("status") or "UNKNOWN"
        )
        ml_probability = float(
            ml_result.get("ml_phishing_probability_percent")
            or ml_result.get("ml_phishing_probability")
            or 0.0
        )
        ml_probability = max(0.0, min(100.0, ml_probability))
        ml_legitimate_probability = float(
            ml_result.get("legitimate_probability")
            or ml_result.get("ml_legitimate_probability")
            or 0.0
        )
        ml_risk_score = _clamp_score(ml_result.get("risk_score", 0))
        ml_risk_level = _normalize_status(ml_result.get("risk_level", "SAFE"))

        # Feature dict.
        features = ml_result.get("features", {})
        if not isinstance(features, dict):
            features = {}

        # Trusted-domain fields.
        trusted_domain = bool(ml_result.get("trusted_domain", False))
        trusted_domain_name = ml_result.get("trusted_domain_name")
        trusted_domain_override = bool(ml_result.get("trusted_domain_override", False))
        trusted_registered_domain = ml_result.get(
            "trusted_registered_domain", ml_result.get("registered_domain")
        )

        # Security evidence score.
        security_evidence = _clamp_score(
            ml_result.get("security_evidence_score") or ml_result.get("security_score") or 0
        )

        # Structural danger flag.
        structural_danger = bool(
            ml_result.get("structural_danger", False)
            or features.get("is_domain_ip", 0)
            or features.get("has_at_symbol", 0)
            or features.get("has_punycode_domain", 0)
            or features.get("has_punycode", 0)
            or features.get("has_javascript", 0)
            or features.get("has_data_scheme", 0)
        )

        # --- Google Safe Browsing & URLhaus ---
        gsb_flagged = gsb_result is not None and bool(gsb_result.get("matches"))
        if gsb_flagged:
            reasons.insert(0, "Google Safe Browsing: URL found in threat database")

        urlhaus_flagged = bool(urlhaus_result and urlhaus_result.get("listed") is True)
        urlhaus_rate_limited = bool(urlhaus_result and urlhaus_result.get("rate_limited"))
        if urlhaus_flagged:
            source_name = urlhaus_result.get("source", "URLhaus")
            threat_name = urlhaus_result.get("threat", "malicious")
            reasons.insert(0, f"Threat feed match ({source_name}): {threat_name}")
        elif urlhaus_rate_limited:
            reasons.append("URLhaus threat feed rate-limited — reputation UNKNOWN, treat with caution")

        confirmed_threat = gsb_flagged or urlhaus_flagged

        # --- URL shortener note ---
        if was_shortened:
            reasons.insert(
                0,
                f"Short URL resolved to final destination: {resolved_url}",
            )

        # --- Domain age (WHOIS or RDAP fallback) ---
        if domain_age is None and isinstance(domain_intel, dict):
            rdap_age = (domain_intel.get("rdap") or {}).get("domain_age_days")
            if isinstance(rdap_age, int):
                domain_age = rdap_age
        age_delta, age_reason = domain_age_risk(domain_age)
        if age_reason:
            reasons.append(age_reason)
        # Bump security evidence with domain-age signal (capped at 20 overall).
        security_evidence = min(20, security_evidence + age_delta)

        # --- Page content inspection (opt-in) ---
        content_score = 0
        content_reasons: list[str] = []
        if url_request.fetch_content and not trusted_domain:
            content_score, content_reasons = await loop.run_in_executor(
                _io_executor,
                _inspect_page_content,
                analysis_url,
                str(ml_result.get("registered_domain", "")),
            )
            reasons.extend(content_reasons)
            security_evidence = min(20, security_evidence + content_score)

        # Append ML reason when MALICIOUS and not overridden by trusted-domain.
        ml_reason = (
            f"ML model prediction: {ml_prediction} "
            f"({ml_probability:.2f}% phishing probability)"
        )
        if ml_prediction == "MALICIOUS" and not (trusted_domain and trusted_domain_override):
            reasons.append(ml_reason)

        # Append trusted-domain explanation.
        if trusted_domain and trusted_domain_override:
            if trusted_domain_name:
                reasons.append(
                    f"Trusted-domain safeguard recognized {trusted_domain_name} "
                    "as a trusted legitimate domain."
                )
            else:
                reasons.append("Trusted-domain safeguard recognized this domain as trusted.")

        # Append security evidence score.
        if security_evidence > 0:
            reasons.append(f"Security evidence score: {security_evidence}/20")

        # De-duplicate reasons (preserve order).
        reasons = list(dict.fromkeys(str(r) for r in reasons))

        # Final hybrid decision (enforces score band consistency).
        final_decision = _build_final_decision(
            rule_result,
            {**ml_result, "security_evidence_score": security_evidence, "structural_danger": structural_danger},
        )
        final_status = _normalize_status(final_decision.get("status", "UNKNOWN"))
        final_risk = _clamp_score(final_decision.get("risk_score", 0))
        if confirmed_threat:
            final_status = "MALICIOUS"
            final_risk = max(final_risk, 92)
        final_safety = _safety_score(final_risk)
        decision_source = str(final_decision.get("decision_source", "Hybrid Analysis"))

        confidence_info = compute_confidence_assessment(
            ml_prob_percent=ml_probability,
            security_evidence=security_evidence,
            trusted_domain_override=bool(trusted_domain and trusted_domain_override and not confirmed_threat),
            confirmed_threat=confirmed_threat,
        )

        if (
            url_request.allow_inconclusive
            and confidence_info["uncertain_prediction"]
            and not confirmed_threat
            and not (trusted_domain and trusted_domain_override)
            and final_status != "MALICIOUS"
        ):
            final_status = "INCONCLUSIVE"
            reasons.insert(
                0,
                "Model prediction falls in the uncertain band without strong deterministic indicators; marked INCONCLUSIVE rather than assuming safety.",
            )

        explanation = None
        if url_request.include_explanation:
            explanation = compute_feature_explanation(
                model=RF_MODEL,
                feature_names=FEATURE_NAMES,
                feature_values=features,
                prob_percent=ml_probability,
                background_sample=BACKGROUND_SAMPLE,
            )

        # Append a human-readable verdict sentence.
        if final_status == "MALICIOUS":
            reasons.append(
                "The URL contains strong malicious indicators and was classified as malicious."
            )
        elif final_status == "SUSPICIOUS":
            reasons.append(
                "The URL requires caution but was not classified as confirmed malicious."
            )
        elif final_status == "INCONCLUSIVE":
            reasons.append(
                "Automated signals are inconclusive; verify the destination before proceeding."
            )
        elif final_status == "SAFE" and not reasons:
            reasons.append("No major malicious URL characteristics were detected.")

        # Final de-duplicate pass.
        reasons = list(dict.fromkeys(str(r) for r in reasons))

        sanitized_url = sanitize_url_for_storage(rule_result.get("url", submitted_url))
        report_metadata = {
            "ml_phishing_probability": ml_probability,
            "security_evidence_score": security_evidence,
            "trusted_domain": trusted_domain,
            "gsb_flagged": gsb_flagged,
            "urlhaus_flagged": urlhaus_flagged,
            "domain_age_days": domain_age,
            "confidence_level": confidence_info["confidence_level"],
            "domain_intelligence": domain_intel,
            "explanation": explanation,
        }

        scan_id = None
        if url_request.save_to_history:
            scan_id = save_scan(
                url=sanitized_url or rule_result.get("url", submitted_url),
                risk_score=final_risk,
                safety_score=final_safety,
                status=final_status,
                reasons=" | ".join(reasons),
                metadata=report_metadata,
            )

        # Build and return the full response.
        rule_risk_score = _clamp_score(rule_result.get("risk_score", 0))
        return {
            # Core result
            "scan_id": scan_id,
            "url": analysis_url,
            "sanitized_url": sanitized_url,
            "original_url": submitted_url,
            "was_shortened": was_shortened,
            "status": final_status,
            "prediction": final_status,
            "risk_level": final_status,
            "risk_score": final_risk,
            "safety_score": final_safety,
            "prediction_code": 1 if final_status == "MALICIOUS" else 0,
            "model_confidence": confidence_info["model_confidence"],
            "confidence_level": confidence_info["confidence_level"],
            "uncertain_prediction": confidence_info["uncertain_prediction"],
            # Rule-based aliases (legacy compatibility)
            "rule_risk_score": rule_risk_score,
            "rule_safety_score": _safety_score(rule_risk_score),
            "rule_status": _normalize_status(rule_result.get("status", "UNKNOWN")),
            # Reasons
            "reasons": reasons,
            # ML model details
            "ml_prediction": ml_prediction,
            "ml_prediction_code": ml_result.get(
                "prediction_code", 1 if ml_prediction == "MALICIOUS" else 0
            ),
            "ml_phishing_probability": ml_probability,
            "ml_legitimate_probability": ml_legitimate_probability,
            "ml_risk_score": ml_risk_score,
            "ml_risk_level": ml_risk_level,
            "ml_features": features,
            # Security evidence
            "security_score": security_evidence,
            "security_evidence_score": security_evidence,
            "content_inspection_score": content_score,
            "content_inspection_active": url_request.fetch_content,
            # Trusted-domain fields
            "trusted_domain": trusted_domain,
            "trusted_domain_name": trusted_domain_name,
            "trusted_domain_override": trusted_domain_override,
            "trusted_registered_domain": trusted_registered_domain,
            "structural_danger": structural_danger,
            # Metadata
            "analysis_engine": (
                "Rule-Based + Machine Learning + Trusted-Domain Safeguard"
                + (" + Google Safe Browsing" if gsb_flagged else "")
                + (" + URLhaus Feed" if urlhaus_flagged else "")
                + (" + Domain Age" if domain_age is not None else "")
                + (" + URL Unshortening" if was_shortened else "")
                + (" + Page Content Inspection" if url_request.fetch_content else "")
                + (" + Explainable AI" if explanation else "")
            ),
            "final_decision_source": decision_source,
            "model_version": ml_result.get("model_version", "V7.4"),
            "model_type": ml_result.get("model_type", "RandomForestClassifier"),
            "feature_count": ml_result.get("feature_count", len(features)),
            # Threat & domain intelligence enrichment
            "gsb_flagged": gsb_flagged,
            "urlhaus_flagged": urlhaus_flagged,
            "urlhaus_details": urlhaus_result,
            "domain_age_days": domain_age,
            "domain_intelligence": domain_intel,
            "explanation": explanation,
            "pdf_report_url": f"/api/history/{scan_id}/report" if scan_id else None,
            "elapsed_ms": elapsed_ms,
        }

    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid URL: {exc}")
    except FileNotFoundError as exc:
        raise HTTPException(status_code=500, detail=f"ML model is not available: {exc}")
    except Exception as exc:
        traceback.print_exc()
        raise HTTPException(
            status_code=500,
            detail=f"Unable to analyze URL: {type(exc).__name__}: {exc}",
        )


# ---------------------------------------------------------------------------
# POST /api/scan — lightweight scan (predictor only)
# ---------------------------------------------------------------------------

@router.post("/scan")
@limiter.limit("60/minute")
def scan_url(request: Request, url_request: URLRequest):
    """
    Scan a URL using the V7.4 predictor and save the result.

    This endpoint calls predict_url() directly (not analyze_url_endpoint) to
    avoid the double save_scan() that would occur if the full analyze endpoint
    were reused — that endpoint already calls save_scan() internally.
    """
    try:
        url = url_request.url.strip()
        if not url:
            raise ValueError("URL cannot be empty.")

        ml_result = _cached_predict(url)
        if not isinstance(ml_result, dict):
            raise ValueError("Scan analyzer returned invalid data.")

        final_status = _normalize_status(
            ml_result.get("status") or ml_result.get("prediction") or "UNKNOWN"
        )
        final_risk = _clamp_score(ml_result.get("risk_score", 0) or 0)
        final_safety = 100 - final_risk

        reasons_list = ml_result.get("reasons", [])
        if not isinstance(reasons_list, list):
            reasons_list = []

        save_scan(
            url=ml_result.get("url", url),
            risk_score=final_risk,
            safety_score=final_safety,
            status=final_status,
            reasons=" | ".join(str(r) for r in reasons_list),
        )

        return {**ml_result, "scan_endpoint": "/api/scan", "scan_completed": True}

    except HTTPException:
        raise
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid URL: {exc}")
    except Exception as exc:
        traceback.print_exc()
        raise HTTPException(
            status_code=500,
            detail=f"Unable to scan URL: {type(exc).__name__}: {exc}",
        )


# ---------------------------------------------------------------------------
# GET /api/history — paginated scan history (via modular router)
# ---------------------------------------------------------------------------

@router.post("/explain")
def explain_url(url_request: URLRequest):
    """Compute on-demand feature attributions and optional domain intel without saving."""
    try:
        url = url_request.url.strip()
        if not url:
            raise ValueError("URL cannot be empty.")
        ml_result = _cached_predict(url)
        features = ml_result.get("features", {}) or {}
        prob = float(
            ml_result.get("ml_phishing_probability_percent")
            or ml_result.get("ml_phishing_probability")
            or 0.0
        )
        explanation = compute_feature_explanation(
            model=RF_MODEL,
            feature_names=FEATURE_NAMES,
            feature_values=features,
            prob_percent=prob,
            background_sample=BACKGROUND_SAMPLE,
        )
        dom_intel = (
            fetch_domain_intelligence_async(url) if url_request.include_domain_intel else None
        )
        return {
            "url": url,
            "status": ml_result.get("status"),
            "risk_score": ml_result.get("risk_score"),
            "ml_phishing_probability": prob,
            "explanation": explanation,
            "domain_intelligence": dom_intel,
        }
    except ValueError as exc:
        raise HTTPException(status_code=400, detail=f"Invalid URL: {exc}")
    except Exception as exc:
        raise HTTPException(status_code=500, detail=f"Unable to explain URL: {exc}")


# ---------------------------------------------------------------------------
# GET /api/analyze/{scan_id} — deferred enrichment
# ---------------------------------------------------------------------------

@router.get("/analyze/{scan_id}")
async def get_analysis_by_id(scan_id: int, include_explanation: bool = False, include_domain_intel: bool = False):
    """Re-fetch a saved scan and optionally compute SHAP/domain intel on demand.

    Useful for the extension's "View Full Analysis" button — the initial scan
    is fast (no SHAP/domain intel), and richer details are loaded lazily here.
    Returns 404 if scan_id is not found in scan_history.
    """
    from backend.app.database.db import get_scan_by_id
    scan = get_scan_by_id(scan_id)
    if not scan:
        raise HTTPException(status_code=404, detail=f"Scan {scan_id} not found.")

    url = scan.get("url", "")
    metadata = scan.get("metadata") or {}
    explanation = metadata.get("explanation")
    domain_intel = metadata.get("domain_intelligence")

    loop = asyncio.get_event_loop()

    # Compute SHAP on demand if not already stored and requested
    if include_explanation and not explanation:
        try:
            ml_result = await loop.run_in_executor(_io_executor, _cached_predict, url)
            features = ml_result.get("features", {}) or {}
            prob = float(ml_result.get("ml_phishing_probability_percent") or 0.0)
            explanation = compute_feature_explanation(
                model=RF_MODEL,
                feature_names=FEATURE_NAMES,
                feature_values=features,
                prob_percent=prob,
                background_sample=BACKGROUND_SAMPLE,
            )
        except Exception:
            explanation = None

    # Compute domain intel on demand if not stored and requested
    if include_domain_intel and not domain_intel and url:
        try:
            domain_intel = await fetch_domain_intelligence_async(url)
        except Exception:
            domain_intel = None

    return {
        **scan,
        "explanation": explanation,
        "domain_intelligence": domain_intel,
    }


# Mount modular domain routers while preserving /api prefix
router.include_router(history_router)
router.include_router(feedback_router)
router.include_router(admin_router)
router.include_router(system_router)
router.include_router(auth_router)
router.include_router(prefs_router)
