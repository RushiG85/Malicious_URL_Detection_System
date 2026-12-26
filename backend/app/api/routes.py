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
import ipaddress
import logging
import re
import socket
import ssl
import time
import traceback
from concurrent.futures import ThreadPoolExecutor
from functools import lru_cache
from urllib.parse import urlsplit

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
from backend.app.services.risk_engine import _build_final_decision, _normalize_status, _clamp_score, _safety_score
from backend.app.services.predictor import (
    BACKGROUND_SAMPLE,
    DECISION_THRESHOLDS,
    MALICIOUS_THRESHOLD,
    FEATURE_NAMES,
    RF_MODEL,
    is_hosting_domain, is_informational_path,
    normalize_url_for_analysis,
    predict_url,
)
from backend.app.services.openphish import lookup as openphish_listed, database_lookup, PHISHING_DB
from backend.app.services.threat_intel import (
    check_google_safe_browsing,
    check_urlhaus,
    domain_age_risk,
    get_domain_age_days,
    resolve_short_url, _is_shortener_url,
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
    rendered_sensitive: bool = False
    rendered_page_checked: bool = False
    rendered_page_state: str = "unspecified"
    rendered_unsafe_action: bool = False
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

def _loopback(url):
    host = (urlsplit(url).hostname or "").lower().rstrip(".")
    if host == "localhost" or host.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(host)
    except ValueError:
        return False
    return (getattr(address, "ipv4_mapped", None) or address).is_loopback


def _cached_predict(url: str):
    from backend.app.services import predictor
    if _loopback(url):
        target = urlsplit(url)
        if (target.scheme in ("http", "https") and target.username is None
                and re.fullmatch(r"[/a-zA-Z0-9_-]*", target.path)
                and not target.query and not target.fragment):
            return dict(url=url, status="INCONCLUSIVE", prediction="INCONCLUSIVE",
                        risk_score=0, safety_score=100, model_version="local",
                        reasons=["Local service outside the public URL model's scope. Safety unverified."])
    return _predict_for_policy(url, predictor.TRUSTED_REGISTERED_DOMAINS)


@lru_cache(maxsize=512)
def _predict_for_policy(url: str, policy: frozenset) -> dict:
    """Cache predictions only for the current trust policy."""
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


def _inspect_page_content(url: str, registered_domain: str, chain=None, flags=None) -> tuple[int | None, list[str]]:
    """A missing score means the requested inspection could not complete."""
    try:
        from backend.app.services.content_inspector import inspect_public, form_signals, PageUnavailable
        from backend.app.services.predictor import get_registered_domain

        destination, raw = inspect_public(url, chain=chain)
        if not raw.strip():
            raise PageUnavailable("empty_html")
        registered_domain = get_registered_domain(urlsplit(destination).hostname or "")
        score, reasons = form_signals(destination, raw, flags)
        html = raw.lower()
        if chain and len(chain) > 1:
            domains = [get_registered_domain(urlsplit(v).hostname or "") for v in chain]
            if len(set(domains)) >= 3:
                score += 2
                reasons.append("Redirect chain crosses several unrelated domains")
            if any(a.startswith("https://") and b.startswith("http://") for a, b in zip(chain, chain[1:])):
                score += 3
                reasons.append("Redirect changes from HTTPS to unencrypted HTTP")
            if domains[0] != domains[-1] and score >= 2:
                score += 1
                reasons.append("The inspected page is on a different site")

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
            for brand in sorted(_CONTENT_BRANDS):
                if re.search(r"\b" + re.escape(brand) + r"\b", title_text) and brand not in registered_domain:
                    score += 3
                    if flags is not None:
                        flags["title_mismatch"] = True
                    reasons.append(
                        f"Page title references '{brand}' but the domain is not {brand}.com"
                    )
                    break

    except Exception as exc:
        logger.debug("HTML inspection failed (%s)", type(exc).__name__)
        if flags is not None:
            if isinstance(exc, PageUnavailable):
                flags["failure"] = exc.reason
            elif isinstance(exc, ssl.SSLCertVerificationError):
                flags["failure"] = "certificate_verification"
            elif isinstance(exc, socket.gaierror):
                flags["failure"] = "dns"
            elif isinstance(exc, TimeoutError):
                flags["failure"] = "timeout"
            else:
                flags["failure"] = "fetch_or_parse"
        return None, ["HTML inspection could not be completed. Page content is unverified."]

    return (min(score, 10), reasons)


# ---------------------------------------------------------------------------
# Internal helpers
# ---------------------------------------------------------------------------

# ---------------------------------------------------------------------------
# POST /api/analyze — full hybrid analysis
# ---------------------------------------------------------------------------

@router.post("/analyze")
@limiter.limit("60/minute")
async def analyze_url_endpoint(request: Request, url_request: URLRequest):
    """
    Analyze a URL using the active hybrid pipeline.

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

        t0 = time.monotonic()
        # --- Step 1: Resolve URL shorteners BEFORE analysis ---
        chain = []
        resolved_url = submitted_url if _loopback(submitted_url) else await loop.run_in_executor(
            _io_executor, resolve_short_url, submitted_url, chain
        )
        was_shortened = resolved_url != submitted_url
        analysis_url = normalize_url_for_analysis(resolved_url)
        local = _loopback(analysis_url)

        async def remote_check(check):
            if local:
                return None
            return await loop.run_in_executor(_io_executor, check, analysis_url)

        # --- Step 2: Run ML prediction + threat-intel enrichment concurrently ---
        # Domain intel now uses its own async gather (DNS+TLS+RDAP in parallel),
        # so we await it directly instead of pushing it into the thread-pool.
        domain_intel_coro = (
            fetch_domain_intelligence_async(analysis_url)
            if url_request.include_domain_intel and not local
            else asyncio.sleep(0, result=None)
        )
        page_chain, page_flags = [], {}
        page_task = (
            loop.run_in_executor(_io_executor, _inspect_page_content, analysis_url, "", page_chain, page_flags)
            if url_request.fetch_content and not local else asyncio.sleep(0, result=(0, []))
        )
        ml_result, gsb_result, urlhaus_result, domain_age, domain_intel, page = await asyncio.gather(
            loop.run_in_executor(_io_executor, _cached_predict, analysis_url),
            remote_check(check_google_safe_browsing),
            remote_check(check_urlhaus),
            remote_check(get_domain_age_days),
            domain_intel_coro, page_task,
        )
        if not isinstance(ml_result, dict):
            raise ValueError("The URL predictor returned invalid data.")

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
        ml_risk_score = _clamp_score(ml_probability)
        ml_risk_level = _normalize_status(ml_result.get("ml_risk_level", ml_prediction))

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

        # Apply exact URL checks to the submitted address and every observed hop.
        checked_urls = tuple(dict.fromkeys((submitted_url, *chain, analysis_url, *page_chain)))
        def local_result(lookup):
            results = [lookup(item) for item in checked_urls]
            if any(results):
                return True
            return None if None in results else False

        local_match = local_result(openphish_listed)
        db_enabled = PHISHING_DB.is_file()
        db_match = local_result(database_lookup) if db_enabled else None
        openphish_flagged = local_match is True

        def feed_status(result, flagged):
            if flagged:
                return "matched"
            if result is None:
                return "disabled"
            if result.get("rate_limited"):
                return "rate_limited"
            return "unavailable" if result.get("unavailable") else "no_match"

        reputation = {
            "google_safe_browsing": feed_status(gsb_result, gsb_flagged),
            "urlhaus": feed_status(urlhaus_result, urlhaus_flagged),
            "openphish": "unavailable" if local_match is None else ("matched" if local_match else "no_match"),
        }
        reputation["phishing_database"] = (
            "disabled" if not db_enabled else "unavailable" if db_match is None
            else "matched" if db_match else "no_match"
        )
        if db_match:
            reasons.insert(0, "Exact URL match in the Phishing.Database active snapshot")
        failures = [k for k,v in reputation.items() if v in ("unavailable", "rate_limited")]
        if failures:
            reasons.append("Reputation checks incomplete: " + ", ".join(failures))
        reputation_checked = any(state in ("matched", "no_match") for state in reputation.values())
        if not reputation_checked:
            reasons.append("No reputation check completed. URL rules received the threat weight.")
        if openphish_flagged:
            reasons.insert(0, "Exact URL match in the current OpenPhish snapshot")
        confirmed_threat = gsb_flagged or urlhaus_flagged or openphish_flagged or db_match is True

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
        inspection = "disabled"
        content_score = 0
        corroborated_page = False
        content_reasons: list[str] = []
        if local:
            inspection = "skipped_local"
        if url_request.fetch_content and not local:
            content_score, content_reasons = page
            inspection = "failed" if content_score is None else "completed"
            content_score = content_score or 0
            # A browser hint alone cannot promote a warning to a block.
            corroborated_page = bool(
                inspection == "completed" and page_flags.get("sensitive_transfer")
                and page_flags.get("title_mismatch") and features.get("brand_impersonation")
                and not trusted_domain_override and ml_probability >= 100 * DECISION_THRESHOLDS["ml_high"]
            )
            if url_request.rendered_sensitive:
                content_score = max(content_score, 2)
                content_reasons.append("The rendered page requests sensitive information")
                if url_request.rendered_unsafe_action:
                    content_score = max(content_score, 6)
                    content_reasons.append("A rendered sensitive form submits across sites or over HTTP")
            reasons.extend(content_reasons)
            security_evidence = min(20, security_evidence + content_score)

        if local and url_request.fetch_content and url_request.rendered_sensitive and url_request.rendered_unsafe_action:
            content_score = 6
            reasons.append("A rendered sensitive form submits across sites or over HTTP")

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

        confidence_info = compute_confidence_assessment(
            ml_prob_percent=ml_probability,
            security_evidence=security_evidence,
            trusted_domain_override=bool(trusted_domain and trusted_domain_override and not confirmed_threat),
            confirmed_threat=confirmed_threat,
            threshold=MALICIOUS_THRESHOLD,
        )

        uncertain = (url_request.allow_inconclusive and confidence_info["uncertain_prediction"]
                     and not (trusted_domain and trusted_domain_override))
        target = urlsplit(analysis_url)
        low_risk = (
            target.scheme == "https" and target.port in (None, 443)
            and target.username is None and not was_shortened and not structural_danger
            and security_evidence == 0
            and ml_probability < 100 * min(MALICIOUS_THRESHOLD, DECISION_THRESHOLDS["uncertain_prob_low"])
        )
        trusted_host = (
            trusted_domain_override and trusted_registered_domain
            and target.hostname in (trusted_registered_domain, "www." + trusted_registered_domain)
            and target.scheme == "https" and target.port in (None, 443)
            and target.username is None and not was_shortened and not structural_danger
        )
        direct_trusted = (
            low_risk and trusted_host
            and not target.query and not target.fragment
        )
        unresolved = (_is_shortener_url(analysis_url) and not any(
            not _is_shortener_url(hop) for hop in page_chain
        ))
        if unresolved:
            reasons.append("Could not verify the destination of this shortened link")
        # With no reputation result, require independent support for a low-risk
        # URL. A trusted name alone cannot clear a high model score or a failed fetch.
        # Only direct, inspected first-party routes can outweigh a high ML score.
        familiar_path = (
            trusted_host and inspection == "completed" and not age_delta
            and content_score == 0 and security_evidence <= 2
            and len(page_chain) <= 1 and not target.fragment
            and (
                (trusted_registered_domain == "chatgpt.com" and not target.query
                 and re.fullmatch(r"/c/[a-f0-9-]{36}/?", target.path))
                or (trusted_registered_domain == "linkedin.com" and not target.query
                    and target.path in ("/feed/", "/feed/foryou/"))
                or (trusted_registered_domain == "youtube.com" and target.path == "/watch")
                or (trusted_registered_domain == "google.com" and target.path == "/search")
            )
            and not re.search(r"(?i)(?:https?[:%]|//|%2f%2f|redirect|returnurl|next=)", target.query)
        )
        # A browser observation supplements independent evidence. Preserve the
        # server failure and never use this hint to clear a warning or a block.
        browser_state = url_request.rendered_page_state
        if browser_state not in {"loading", "unsupported", "challenge", "empty", "embedded",
                                  "completed", "disabled", "unavailable", "unspecified"}:
            browser_state = "unavailable"
        browser_support = bool(
            browser_state in {"completed", "unspecified"} and
            inspection == "failed" and url_request.rendered_page_checked
            and page_flags.get("failure") in {
                "http_401", "http_403", "http_429", "http_503", "http_999", "timeout", "empty_html"
            }
            and not url_request.rendered_sensitive and not url_request.rendered_unsafe_action
            and not unresolved and not was_shortened and len(page_chain) <= 1
            and reputation_checked and not confirmed_threat and not age_delta
            and not target.query and not target.fragment
            and ml_result.get("status") == "SAFE"
            and (
                (low_risk and domain_age is not None)
                or (trusted_host and security_evidence == 0 and (
                    (trusted_registered_domain == "claude.ai" and
                     re.fullmatch(r"/(?:new|chat/[0-9a-f-]{36})/?", target.path))
                    or (trusted_registered_domain == "linkedin.com" and
                        re.fullmatch(r"/(?:in/[a-zA-Z0-9_-]+|feed(?:/foryou)?)/?", target.path))
                    or (trusted_registered_domain == "chatgpt.com" and
                        re.fullmatch(r"/c/[0-9a-f-]{36}/?", target.path))
                ))
            )
        )
        if inspection == "failed" and not browser_support:
            if url_request.rendered_sensitive or url_request.rendered_unsafe_action:
                gap = "sensitive form evidence"
            elif not url_request.rendered_page_checked or browser_state not in {"completed", "unspecified"}:
                gap = "browser inspection " + browser_state
            elif not reputation_checked:
                gap = "no completed reputation check"
            else:
                gap = "fetch failure or URL evidence outside trusted fallback conditions"
            reasons.append("Browser fallback unavailable: " + gap)
        if browser_support:
            reasons.append("Browser page checks supplemented a failed server inspection.")
        supported_visit = (
            (low_risk and inspection == "completed")
            or familiar_path
            or (direct_trusted and inspection == "disabled")
        )
        incomplete = (
            unresolved
            or (inspection == "failed" and not browser_support
                and not (direct_trusted and reputation_checked
                         and page_flags.get("failure") != "certificate_verification"))
            or (not reputation_checked and not supported_visit)
        )
        registered_domain = ml_result.get("registered_domain") or ""
        # Compare numeric and character responses without changing the ensemble.
        parts = ml_result.get("component_probabilities") or {}
        disagreement = (
            min(parts.get("forest", 0), parts.get("xgboost", 0)) >= 85
            and parts.get("text2", 100) < 10 and parts.get("text0", 100) < 30
        )
        if disagreement:
            reasons.append("Tree models indicated high risk but host and full URL text models disagreed.")
        # A completed direct HTTPS fetch already verified the certificate.
        tls = (domain_intel or {}).get("tls") or {}
        established = domain_age is not None and domain_age >= 365
        simple_route = (
            not target.query and not target.fragment and target.username is None
            and target.scheme == "https" and target.port in (None, 443)
            and re.fullmatch(r"/[a-zA-Z0-9_/-]{1,180}", target.path)
            and not re.search(r"login|sign.?in|account|password|payment|verify|redirect|captcha|oauth|wallet|download|checkout|reset", target.path, re.I)
        )
        supported_page = (
            inspection == "completed" and not content_score and not was_shortened
            and len(page_chain) <= 1 and not page_flags.get("has_form")
            and not page_flags.get("has_hidden_frame") and not structural_danger
            and reputation_checked and domain_age is not None and domain_age >= 90
            and not features.get("brand_impersonation") and not is_hosting_domain(target.hostname or "")
            and target.hostname in (registered_domain, "www." + registered_domain)
            and tls.get("available") is not False
            and (is_informational_path(target) or (
                established and disagreement and simple_route
                and security_evidence == 0 and not features.get("suspicious_domain_structure")
                and page_flags.get("article_content") and not page_flags.get("embedded")
            ))
        )
        decision = _build_final_decision(
            rule_result, ml_result, content_score=content_score, age_delta=age_delta,
            confirmed=confirmed_threat, reputation_checked=reputation_checked,
            html_unavailable=inspection == "failed" and not browser_support and not content_score,
            uncertain=uncertain, incomplete=incomplete,
            corroborated_page=corroborated_page, supported_page=supported_page,
        )
        final_status = decision["status"]
        if trusted_domain_override and final_status == "SAFE" and ml_probability >= 100 * MALICIOUS_THRESHOLD:
            reasons.append("The URL model flagged this address, but the trusted-domain check determined the final verdict.")
        # Confidence in the final decision is distinct from ML probability.
        if confirmed_threat or corroborated_page:
            decision_confidence = "HIGH"
        elif final_status == "INCONCLUSIVE":
            decision_confidence = "LOW"
        elif (incomplete or disagreement or inspection == "failed" or uncertain or failures or not reputation_checked
              or (trusted_domain_override and ml_probability >= 100 * MALICIOUS_THRESHOLD)
              or (content_score >= 5 and ml_prediction == "SAFE")):
            decision_confidence = "MEDIUM"
        else:
            decision_confidence = confidence_info["confidence_level"]
        final_risk = decision["risk_score"]
        final_safety = decision["safety_score"]
        decision_source = decision["decision_source"]
        if decision_source in ("Low combined evidence on an inspected informational page",
                               "URL warning retained despite low combined score"):
            reasons.append(decision_source)
        if final_status == "INCONCLUSIVE" and uncertain:
            reasons.insert(
                0,
                "Model prediction falls in the uncertain band without strong deterministic indicators; marked INCONCLUSIVE rather than assuming safety.",
            )

        explanation = None
        if url_request.include_explanation and RF_MODEL is not None and not local:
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

        elapsed_ms = round((time.monotonic() - t0) * 1000)
        logger.info("analysis status=%s risk=%s elapsed_ms=%d", final_status, final_risk, elapsed_ms)
        sanitized_url = sanitize_url_for_storage(rule_result.get("url", submitted_url))
        inspection_info = {
            "component_probabilities": ml_result.get("component_probabilities", {}),
            "risk_components": decision["risk_components"],
            "risk_weights_pct": decision["risk_weights_pct"],
            "weighted_evidence": decision["weighted_evidence"],
            "decision_confidence": decision_confidence,
            "content_inspection_status": inspection,
            "content_inspection_failure": page_flags.get("failure"),
            "browser_inspection_used": browser_support,
            "browser_inspection_state": browser_state,
            "model_disagreement": disagreement,
            "content_inspection_active": url_request.fetch_content and not local,
            "content_inspection_score": content_score if inspection == "completed" or content_score else None,
            "threat_check_status": reputation,
            "phishing_database_flagged": db_match is True,
            "redirect_hops": max(0, len(chain) - 1) + max(0, len(page_chain) - 1),
        }
        report_metadata = {
            **inspection_info,
            "ml_phishing_probability": ml_probability,
            "security_evidence_score": security_evidence,
            "trusted_domain": trusted_domain,
            "gsb_flagged": gsb_flagged,
            "urlhaus_flagged": urlhaus_flagged,
            "openphish_flagged": openphish_flagged,
            "domain_age_days": domain_age,
            "confidence_level": decision_confidence,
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
            "model_confidence": confidence_info["model_confidence"] if FEATURE_NAMES else None,
            "confidence_level": decision_confidence,
            "uncertain_prediction": final_status == "INCONCLUSIVE",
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
            **inspection_info,
            # Trusted-domain fields
            "trusted_domain": trusted_domain,
            "trusted_domain_name": trusted_domain_name,
            "trusted_domain_override": trusted_domain_override and final_status == "SAFE",
            "trusted_registered_domain": trusted_registered_domain,
            "structural_danger": structural_danger,
            # Metadata
            "analysis_engine": (
                "Rule-Based + Machine Learning + Trusted-Domain Safeguard"
                + (" + Google Safe Browsing" if gsb_flagged else "")
                + (" + OpenPhish" if openphish_flagged else "")
                + (" + Phishing.Database" if db_match else "")
                + (" + URLhaus Feed" if urlhaus_flagged else "")
                + (" + Domain Age" if domain_age is not None else "")
                + (" + URL Unshortening" if was_shortened else "")
                + (" + Page Content Inspection" if inspection == "completed" else "")
                + (" + Rendered Form Signals" if url_request.fetch_content and url_request.rendered_sensitive else "")
                + (" + Explainable AI" if explanation else "")
            ),
            "final_decision_source": decision_source,
            "model_version": ml_result.get("model_version", "unavailable"),
            "model_type": ml_result.get("model_type", "RandomForestClassifier"),
            "feature_count": ml_result.get("feature_count", len(features)),
            # Threat & domain intelligence enrichment
            "gsb_flagged": gsb_flagged,
            "urlhaus_flagged": urlhaus_flagged,
            "openphish_flagged": openphish_flagged,
            "urlhaus_details": urlhaus_result,
            "domain_age_days": domain_age,
            "domain_intelligence": domain_intel,
            "explanation": explanation,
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
    Scan a URL using the active predictor and save the result.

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

        if url_request.save_to_history:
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
        dom_intel = asyncio.run(fetch_domain_intelligence_async(url)) if url_request.include_domain_intel and not _loopback(url) else None
        return {
            "url": url,
            "status": ml_result.get("status"),
            "risk_score": ml_result.get("risk_score"),
            "ml_phishing_probability": prob,
            "component_probabilities": ml_result.get("component_probabilities", {}),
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
