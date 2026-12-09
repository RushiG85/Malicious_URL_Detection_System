# backend/app/services/predictor.py

from __future__ import annotations

import hashlib
import ipaddress
import logging
import os
import re
from pathlib import Path
from typing import Any, Dict, List
from urllib.parse import urlparse, urlsplit

import joblib

from backend.app.config import settings

_predictor_logger = logging.getLogger("url_detection.predictor")

try:
    import tldextract
except ImportError:  # The fallback keeps the API usable until dependencies are installed.
    tldextract = None

import numpy as np

from backend.app.services.url_features_v6 import extract_url_features


# ============================================================
# PATHS
# ============================================================

BASE_DIR = os.path.abspath(
    os.path.join(os.path.dirname(__file__), "../../..")
)

MODEL_PATH = os.path.join(BASE_DIR, "ml", "saved_models", "url_model_v7_4.pkl")


# ============================================================
# MODEL LOADING
# ============================================================

if not os.path.exists(MODEL_PATH):
    raise FileNotFoundError(f"V7.4 model file not found:\n{MODEL_PATH}")

# Compute SHA-256 fingerprint for integrity auditing, then load the model.
with open(MODEL_PATH, "rb") as _f:
    MODEL_SHA256: str = hashlib.sha256(_f.read()).hexdigest()

with open(MODEL_PATH, "rb") as f:
    MODEL_PACKAGE = joblib.load(f)

_predictor_logger.info("Loaded model %s  sha256=%s", MODEL_PATH, MODEL_SHA256)

# WARN-003 fix: emit a clear warning when the model was serialised with a
# different sklearn version than what is currently installed, so that ops
# teams can action a retrain before silent correctness regressions appear.
try:
    import sklearn as _sklearn
    _model_sklearn_ver = MODEL_PACKAGE.get("sklearn_version", None)
    if _model_sklearn_ver and _model_sklearn_ver != _sklearn.__version__:
        import warnings as _warnings
        _warnings.warn(
            f"Model V7.4 was trained with scikit-learn {_model_sklearn_ver} but "
            f"{_sklearn.__version__} is installed. Retrain the model against the "
            f"current environment to eliminate this risk.",
            UserWarning,
            stacklevel=1,
        )
        _predictor_logger.warning(
            "sklearn version mismatch: model=%s installed=%s",
            _model_sklearn_ver,
            _sklearn.__version__,
        )
except Exception:
    pass


# ============================================================
# LOAD MODEL COMPONENTS
# ============================================================

# V7.4 is a Random-Forest-only model.
# The loader is intentionally tolerant of the exact package key used by
# the training script while keeping the rest of the backend API stable.
RF_MODEL = MODEL_PACKAGE.get("model") or MODEL_PACKAGE.get("rf_model")

if RF_MODEL is None:
    raise KeyError(
        "V7.4 model package does not contain a trained model under "
        "'model' or 'rf_model'."
    )

FEATURE_NAMES = MODEL_PACKAGE.get("feature_names", [])

if not FEATURE_NAMES:
    raise KeyError("V7.4 model package is missing 'feature_names'.")

FEATURE_COUNT = int(MODEL_PACKAGE.get("feature_count", len(FEATURE_NAMES)))

# Optional background sample saved during training (100 X_train rows).
# When present it is passed to shap.TreeExplainer for a more stable
# reference distribution.  Absent in older .pkl files — that's fine,
# SHAP falls back gracefully.
BACKGROUND_SAMPLE = MODEL_PACKAGE.get("background_sample", None)

# All model/decision thresholds and score bands live here. The model package's
# saved threshold is the binary ML threshold; final MALICIOUS decisions still
# require the evidence rules in classify_url().
DECISION_THRESHOLDS = {
    "ml_binary": float(MODEL_PACKAGE.get("malicious_threshold", 0.50)),
    "ml_suspicious": 0.50,
    "ml_structural": 0.70,
    "ml_high": 0.85,
    "ml_very_high": 0.95,
    "ml_brand": 0.50,
    "security_suspicious": 3,
    "security_moderate": 5,
    "security_malicious": 8,
    "safe_max_score": 49,
    "suspicious_min_score": 50,
    "suspicious_max_score": 84,
    "malicious_min_score": 85,
    "malicious_max_score": 100,
    # INCONCLUSIVE: ML probability band where the model is uncertain
    "uncertain_prob_low": 0.35,
    "uncertain_prob_high": 0.65,
}

# Backwards-compatible name used by existing response fields.
MALICIOUS_THRESHOLD = DECISION_THRESHOLDS["ml_binary"]

# V7.4 uses only the Random Forest model.
# No character TF-IDF model or calibrator.


# ============================================================
# SECURITY RULE DATA
# ============================================================

SUSPICIOUS_KEYWORDS = {
    "login", "signin", "sign-in", "verify", "verification",
    "account", "update", "secure", "security", "confirm", "confirmation",
    "password", "credential", "bank", "banking", "payment", "invoice",
    "wallet", "unlock", "suspended", "alert", "recovery", "authenticate",
    "validate", "billing", "bonus", "free", "gift", "claim",
    "refund", "delivery", "tax", "document", "review", "expired",
    "upi", "docusign",
}

SUSPICIOUS_TLDS = {
    ".zip", ".review", ".country", ".kim", ".cricket", ".science",
    ".work", ".party", ".click", ".top", ".xyz", ".win", ".download",
    ".stream", ".gdn", ".loan", ".racing", ".date", ".men", ".live",
}


# ============================================================
# KNOWN BRANDS
# ============================================================

KNOWN_BRANDS = {
    "google", "microsoft", "apple", "amazon", "paypal", "facebook",
    "instagram", "twitter", "linkedin", "netflix", "spotify", "github",
    "outlook", "yahoo", "kaggle", "unstop", "tutedude", "chatgpt",
    "openai", "discord", "whatsapp", "telegram", "reddit", "youtube",
    "zoom", "stripe", "razorpay", "paytm", "phonepe",
}


# ============================================================
# TRUSTED REGISTERED DOMAINS
# ============================================================
#
# IMPORTANT:
#
# This is NOT intended to be a complete list of all legitimate
# websites on the Internet.
#
# It is a compatibility safeguard for common legitimate sites.
#
# Registered-domain matching is used.
#
# Example:
#   https://upskill.tutedude.com/dashboard/
#   registered domain: tutedude.com  → trusted
#
#   https://tutedude-login-security.com
#   registered domain: tutedude-login-security.com  → NOT trusted
#
# Strong structural danger indicators can still override the
# trusted-domain safeguard.
# ============================================================

# ============================================================
# TRUSTED DOMAIN FILE LOADER
# ============================================================
#
# Domains are loaded from data/trusted_domains.txt at startup.
# To add a new trusted domain: append it to that file and
# restart the server — no code change required.
#
# The file path can be overridden via the TRUSTED_DOMAINS_FILE
# environment variable.

_TRUSTED_DOMAINS_FILE = Path(
    os.environ.get(
        "TRUSTED_DOMAINS_FILE",
        os.path.join(BASE_DIR, "data", "trusted_domains.txt"),
    )
)


def _load_trusted_domains(path: Path) -> set:
    """Load trusted domains from a text file (one per line, # = comment)."""
    domains: set = set()
    if not path.exists():
        _predictor_logger.warning(
            "trusted_domains.txt not found at %s — falling back to built-in list",
            path,
        )
        return domains
    with open(path, encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#"):
                continue
            domains.add(line.lower())
    _predictor_logger.info(
        "Loaded %d trusted domains from %s", len(domains), path
    )
    return domains


def reload_trusted_domains() -> int:
    """Reload the trusted domain set from disk.  Returns the new count.

    Called at startup and can be triggered again via the admin API endpoint
    without restarting the server.
    """
    global TRUSTED_REGISTERED_DOMAINS
    loaded = _load_trusted_domains(_TRUSTED_DOMAINS_FILE)
    if loaded:
        TRUSTED_REGISTERED_DOMAINS = loaded
    return len(TRUSTED_REGISTERED_DOMAINS)


# Hosting/tenant platforms are deliberately separate from trusted brand domains.
# User-published content on these hosts must never receive a trusted-domain override.
HOSTING_PLATFORM_SUFFIXES = {
    "sites.google.com",
    "amazonaws.com",
    "sharepoint.com",
    # Firebase / Google hosting — user-created app content.
    "firebaseapp.com",
    "web.app",
    # GitHub/GitLab/Cloudflare Pages — user-published static sites.
    "github.io",
    "gitlab.io",
    "pages.dev",
    # Netlify/Vercel/Render/Fly user-deployed apps.
    "netlify.app",
    "vercel.app",
    "onrender.com",
    "fly.dev",
    # Replit user-created repls.
    "repl.co",
    "replit.app",
}

# Loaded from data/trusted_domains.txt at module import time.
# Falls back to an empty set if the file is missing (warning is logged).
TRUSTED_REGISTERED_DOMAINS: set = set()
reload_trusted_domains()


# ============================================================
# HELPER FUNCTIONS
# ============================================================

def _safe_float(value: Any) -> float:
    try:
        return float(value)
    except (TypeError, ValueError):
        return 0.0


def _clamp(value: float, minimum: float = 0.0, maximum: float = 1.0) -> float:
    return max(minimum, min(maximum, value))


def _get_feature_value(features: Dict[str, Any], name: str) -> float:
    return _safe_float(features.get(name, 0))


# ============================================================
# REGISTERED DOMAIN
# ============================================================

def get_registered_domain(hostname: str) -> str:
    """Return the registrable domain using the Public Suffix List when available."""
    if not hostname:
        return ""

    hostname = hostname.strip().lower().strip(".")
    if not hostname:
        return ""

    # IP addresses and single-label hosts are not PSL registrable domains.
    if is_ip_address(hostname) or "." not in hostname:
        return hostname

    if tldextract is not None:
        try:
            # Empty suffix_list_urls uses tldextract's bundled PSL snapshot and
            # avoids a network download on first use.
            extractor = tldextract.TLDExtract(suffix_list_urls=())
            extracted = extractor(hostname)
            if extracted.domain and extracted.suffix:
                return f"{extracted.domain}.{extracted.suffix}".lower()
        except Exception:
            pass

    # Offline fallback for common multi-label suffixes if tldextract is absent.
    parts = hostname.split(".")
    multi_part_suffixes = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "co.in", "firm.in", "net.in", "org.in", "gen.in", "ind.in",
        "com.au", "net.au", "org.au", "edu.au", "co.nz", "org.nz",
        "com.br", "com.cn", "com.sg", "co.jp", "co.za", "com.mx",
        "com.tr", "com.tw", "com.hk", "com.my", "com.ph",
    }
    suffix2 = ".".join(parts[-2:])
    if suffix2 in multi_part_suffixes and len(parts) >= 3:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:])


def is_ip_address(hostname: str) -> bool:
    """Detect standard IPs and common legacy IPv4 representations."""
    if not hostname:
        return False

    host = hostname.strip().strip("[]").split("%", 1)[0]
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        pass

    # Some URL parsers/browsers accept a single 32-bit decimal IPv4 integer.
    if host.isdecimal():
        try:
            value = int(host, 10)
            if 0 <= value <= 0xFFFFFFFF:
                ipaddress.IPv4Address(value)
                return True
        except (ValueError, ipaddress.AddressValueError):
            pass

    # Also detect dotted hexadecimal IPv4 forms such as 0x7f.0.0.1.
    parts = host.split(".")
    if len(parts) == 4:
        values = []
        for part in parts:
            try:
                value = int(part, 16) if part.lower().startswith("0x") else int(part, 10)
            except ValueError:
                values = []
                break
            if not 0 <= value <= 255:
                values = []
                break
            values.append(value)
        if len(values) == 4:
            try:
                ipaddress.IPv4Address(".".join(str(value) for value in values))
                return True
            except ipaddress.AddressValueError:
                pass

    return False


def is_hosting_domain(hostname: str) -> bool:
    """Hosting/tenant platforms must not receive an automatic trusted-domain pass."""
    host = (hostname or "").strip().lower().strip(".")
    if not host:
        return False

    # Google Sites and AWS hostnames are hosting infrastructure. Any subdomain
    # under these suffixes is treated as user-controlled content.
    for suffix in HOSTING_PLATFORM_SUFFIXES:
        if suffix == "sharepoint.com":
            # Keep the official apex distinct; tenant.sharepoint.com is hosted content.
            if host.endswith(".sharepoint.com"):
                return True
        elif host == suffix or host.endswith("." + suffix):
            return True

    return False


# ============================================================
# TRUSTED DOMAIN CHECK
# ============================================================

def is_trusted_registered_domain(hostname: str) -> bool:
    """Return True when the hostname belongs to a trusted registered domain."""
    if is_hosting_domain(hostname):
        return False

    registered_domain = get_registered_domain(hostname)
    if not registered_domain:
        return False

    return registered_domain in TRUSTED_REGISTERED_DOMAINS


# ============================================================
# STRONG SECURITY INDICATOR
# ============================================================

def _is_cross_domain_redirect(url: str) -> bool:
    """Return True when an open-redirect parameter points to a different registered domain.

    Applies only to trusted domains: a legitimate ?continue= or ?redirect= that
    resolves to an *external* domain is a structural danger even when the host
    itself is trusted (DEF-001 fix).
    """
    _REDIRECT_PARAMS = {
        "continue", "redirect", "url", "goto", "return", "returnurl",
        "next", "destination", "redir", "target",
    }
    try:
        parsed = urlsplit(url)
        host_registered = get_registered_domain((parsed.hostname or "").lower())
        if not host_registered:
            return False
        query_string = (parsed.query or "").lower()
        for param in _REDIRECT_PARAMS:
            # Look for param=http(s):// patterns
            for prefix in (f"{param}=http://", f"{param}=https://", f"{param}=http%3a", f"{param}=https%3a"):
                if prefix in query_string:
                    # Extract destination domain
                    idx = query_string.find(prefix) + len(param) + 1
                    dest_raw = (parsed.query or "")[idx:]
                    # URL-decode one level
                    from urllib.parse import unquote, urlsplit as _us
                    dest_decoded = unquote(dest_raw.split("&")[0].split(" ")[0])
                    try:
                        dest_parsed = _us(dest_decoded)
                        dest_host = (dest_parsed.hostname or "").lower()
                        dest_registered = get_registered_domain(dest_host)
                        if dest_registered and dest_registered != host_registered:
                            return True
                    except Exception:
                        pass
    except Exception:
        pass
    return False


def has_strong_security_indicator(
    security_score: int,
    features: Dict[str, Any],
    url: str = "",
) -> bool:
    """Return True only for strong structural indicators.

    A high aggregate score alone is deliberately NOT considered a
    structural danger because legitimate login, search, documentation,
    and account URLs can contain several weak security-related signals.

    Structural danger is restricted to clear network/protocol-layer exploits
    (IP address, @ symbol, punycode, javascript: scheme, data: scheme).
    Domain-structure signals (suspicious_domain_structure, many_hyphens) are
    intentionally NOT included here because hosting-platform subdomain labels
    legitimately contain hyphens and can be long — including them causes false
    positives that override the hosting-platform cap incorrectly.
    Those signals are still penalised via the security evidence score.

    DEF-001 fix is preserved: open-redirect to an external domain is a
    network-layer exploit and therefore remains a structural danger.
    """
    has_ip = bool(
        _get_feature_value(features, "is_domain_ip")
        or _get_feature_value(features, "has_ip_address")
    )
    has_at = bool(_get_feature_value(features, "has_at_symbol"))
    has_punycode = bool(
        _get_feature_value(features, "has_punycode_domain")
        or _get_feature_value(features, "has_punycode")
    )
    has_javascript = bool(
        _get_feature_value(features, "has_javascript")
        or _get_feature_value(features, "contains_javascript")
    )
    has_data = bool(
        _get_feature_value(features, "has_data_scheme")
        or _get_feature_value(features, "contains_data_scheme")
    )

    # Brand impersonation is intentionally NOT treated as a standalone
    # structural danger. Legitimate trusted domains can contain their own
    # brand names in login, account, and service subdomains.
    # Brand impersonation remains handled by classify_url() for non-trusted domains.

    # DEF-001 fix: open-redirect to an external domain is a structural danger
    # even on trusted domains, so the trusted-domain safeguard cannot suppress it.
    cross_domain_redirect = bool(url and _is_cross_domain_redirect(url))

    return bool(
        has_ip or has_at or has_punycode or has_javascript
        or has_data or cross_domain_redirect
    )


def _derive_rule_features(url: str, features: Dict[str, Any]) -> Dict[str, Any]:
    """Add rule-only signals that are not part of the trained 41-feature vector."""
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower()
    scheme = parsed.scheme.lower()

    # The @ sign is dangerous only in the authority/user-info area, not in a query.
    has_at_in_authority = int("@" in parsed.netloc)
    ip_host = int(is_ip_address(hostname))
    has_javascript_scheme = int(scheme == "javascript")
    has_data_scheme = int(scheme == "data")

    # Keep existing model feature names, but give them the correct URL-component semantics.
    features["has_at_symbol"] = has_at_in_authority
    features["is_domain_ip"] = ip_host
    features["has_javascript"] = has_javascript_scheme
    features["has_data_scheme"] = has_data_scheme

    # Rule-only compatibility features. These are not added to FEATURE_NAMES/model input.
    features["has_ip_address"] = ip_host
    features["contains_javascript"] = has_javascript_scheme
    features["contains_data_scheme"] = has_data_scheme
    # FIX-09: Removed '&' and '=' — they are standard query-string delimiters
    # and caused false positives on URLs with many benign parameters.
    features["special_char_count"] = sum(
        character in "@%;$<>\\{}|^`" for character in url
    )
    return features


def _find_suspicious_keywords(text: str) -> List[str]:
    """Match whole tokens only and collapse bank/banking into one signal."""
    found = set()
    for keyword in SUSPICIOUS_KEYWORDS:
        pattern = r"(?<![a-z0-9])" + re.escape(keyword.lower()) + r"(?![a-z0-9])"
        if re.search(pattern, text, flags=re.IGNORECASE):
            canonical = "bank" if keyword.lower() in {"bank", "banking"} else keyword.lower()
            found.add(canonical)
    return sorted(found)


# ============================================================
# SECURITY EVIDENCE
# ============================================================

def calculate_security_evidence(
    url: str,
    features: Dict[str, Any],
) -> tuple[int, List[str]]:
    url_lower = url.lower()
    score = 0
    reasons: List[str] = []

    # --- URL shortener detection ---
    _URL_SHORTENERS = {
        "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
        "buff.ly", "adf.ly", "short.link", "tiny.cc", "cutt.ly", "rb.gy",
        "shorturl.at", "clickmeter.com", "gg.gg", "yourls.org", "l.ead.me",
        "s.id", "v.gd", "2.gp", "yep.it",
    }
    _parsed_sc = urlsplit(url)
    _host_sc = (_parsed_sc.hostname or "").lower().rstrip(".")
    _is_shortener = (
        _host_sc in _URL_SHORTENERS
        or any(_host_sc.endswith("." + s) for s in _URL_SHORTENERS)
    )
    if _is_shortener:
        score += 4  # FIX-03: was +2; +4 guarantees sec_score >= SUSPICIOUS threshold
        reasons.append(
            "URL is a known shortener service — destination cannot be verified without following redirects"
        )

    # --- IP address ---
    if (
        _get_feature_value(features, "is_domain_ip")
        or _get_feature_value(features, "has_ip_address")
    ):
        score += 5
        reasons.append("URL uses an IP address instead of a normal domain")

    # --- @ symbol ---
    if _get_feature_value(features, "has_at_symbol"):
        score += 4
        reasons.append("URL contains @ symbol")

    # --- Punycode ---
    if (
        _get_feature_value(features, "has_punycode")
        or _get_feature_value(features, "has_punycode_domain")
    ):
        score += 4
        reasons.append("URL contains punycode")

    # --- URL length ---
    # Length alone is intentionally a weak signal. This prevents legitimate
    # login/dashboard URLs from automatically becoming malicious.
    url_length = _get_feature_value(features, "url_length")
    if url_length >= 150:
        score += 2
        reasons.append("URL is unusually long")
    elif url_length >= 100:
        score += 1
        reasons.append("URL is relatively long")

    # --- Special characters ---
    special_char_count = _get_feature_value(features, "special_char_count")
    if special_char_count >= 15:
        score += 2
        reasons.append("URL contains many special characters")
    elif special_char_count >= 8:
        score += 1
        reasons.append("URL contains several special characters")

    # --- Suspicious keywords (URL-component aware) ---
    # A single word such as "login" in a normal path or query is common on
    # legitimate websites. Keywords in the hostname carry more weight.
    parsed_components = urlsplit(url)
    hostname_text = (parsed_components.hostname or "").lower()
    path_text = (parsed_components.path or "").lower()
    query_text = (parsed_components.query or "").lower()

    host_keywords = _find_suspicious_keywords(hostname_text)
    path_keywords = _find_suspicious_keywords(path_text)
    query_keywords = _find_suspicious_keywords(query_text)

    if len(host_keywords) >= 3:
        score += 4
    elif len(host_keywords) == 2:
        score += 3
    elif len(host_keywords) == 1:
        score += 1

    # Path/query words are weak context on their own. A lone /login,
    # /account, or ?next=... must not make a URL suspicious.
    # Two or more path keywords together are a moderate signal.
    if len(path_keywords) >= 3:
        score += 2
    elif len(path_keywords) == 2:
        score += 1
    if len(query_keywords) >= 3:
        score += 1
    elif len(query_keywords) == 2:
        score += 1

    found_keywords = sorted(
        set(host_keywords) | set(path_keywords) | set(query_keywords)
    )
    if found_keywords:
        reasons.append(
            "Suspicious security-related keywords: "
            + ", ".join(found_keywords[:5])
        )

    # --- Suspicious TLD (hostname only) ---
    hostname = (urlsplit(url).hostname or "").lower().rstrip(".")
    suspicious_tld = any(hostname.endswith(tld) for tld in SUSPICIOUS_TLDS)
    if suspicious_tld:
        score += 2
        reasons.append("Domain uses a suspicious TLD")

    # --- Suspicious domain structure ---
    if _get_feature_value(features, "suspicious_domain_structure"):
        score += 3
        reasons.append("Domain has suspicious structural characteristics")

    # --- Brand impersonation ---
    if _get_feature_value(features, "brand_impersonation"):
        score += 5
        reasons.append("Possible brand impersonation detected")

    # --- Domain hyphen ratio ---
    domain_hyphen_ratio = _get_feature_value(features, "domain_hyphen_ratio")
    if domain_hyphen_ratio >= 0.20:
        score += 2
        reasons.append("Domain contains an unusually high number of hyphens")

    # --- Domain digit ratio ---
    domain_digit_ratio = _get_feature_value(features, "domain_digit_ratio")
    if domain_digit_ratio >= 0.30:
        score += 2
        reasons.append("Domain contains an unusually high number of digits")

    # --- Path keyword ratio ---
    path_keyword_ratio = _get_feature_value(features, "path_keyword_ratio")
    if path_keyword_ratio >= 0.30:
        score += 2
        reasons.append("URL path contains many suspicious keywords")

    # --- JavaScript scheme ---
    if _get_feature_value(features, "has_javascript"):
        score += 6
        reasons.append("URL uses a JavaScript scheme")

    # --- Data scheme ---
    if _get_feature_value(features, "has_data_scheme"):
        score += 6
        reasons.append("URL uses a data scheme")

    # --- Double slash in path ---
    if _get_feature_value(features, "has_double_slash_in_path"):
        score += 2
        reasons.append("URL contains a double slash in the path")

    # --- Encoded characters ---
    if _get_feature_value(features, "has_encoded_characters"):
        score += 1
        reasons.append("URL contains encoded characters")

    # --- Many subdomains ---
    if _get_feature_value(features, "number_of_subdomains") >= 4:
        score += 2
        reasons.append("URL contains many subdomains")

    # --- Multiple domain hyphens ---
    if _get_feature_value(features, "domain_hyphen_count") >= 3:
        score += 2
        reasons.append("Domain contains multiple hyphens")

    # --- Executable file extension in path ---
    _exe_exts = {".exe", ".bat", ".cmd", ".ps1", ".vbs", ".scr", ".msi", ".dmg", ".apk"}
    _parsed_ec = urlsplit(url)
    _path_lower = (_parsed_ec.path or "").lower()
    if any(_path_lower.endswith(ext) for ext in _exe_exts):
        score += 3
        reasons.append("URL path points to an executable file")

    # --- Open redirect pattern in query string ---
    # FIX-04: Score raised to +4 for all open-redirect params so a lone redirect
    # param guarantees sec_score >= SUSPICIOUS threshold (was split +2/+4).
    # DEF-001 cross-domain redirect detection is preserved via has_strong_security_indicator().
    _query_lower = (_parsed_ec.query or "").lower()
    _open_redirect_params = {
        "next=http", "next=https", "redirect=http", "redirect=https",
        "url=http", "url=https", "goto=http", "goto=https",
        "return=http", "return=https", "returnurl=http", "returnurl=https",
    }
    _open_redirect_found = any(p in _query_lower for p in _open_redirect_params)
    if _open_redirect_found:
        score += 4  # FIX-04: was split +2/+4; now flat +4 for all
        reasons.append("URL query string contains an open-redirect parameter")

    # --- DGA entropy + vowel-ratio rule (DEF-002 fix) ---
    # DGA-generated domains have high Shannon entropy AND a low vowel ratio
    # (random alphanumeric strings have fewer vowels than natural-language words).
    _dga_hostname = (_parsed_ec.hostname or "").lower().rstrip(".")
    # Strip labels to just the registrable domain name part for the entropy check.
    _dga_domain_part = _dga_hostname.split(".")[0] if _dga_hostname else ""
    if len(_dga_domain_part) >= 6:
        from math import log2
        from collections import Counter as _Counter
        _chars = _dga_domain_part
        _c = _Counter(_chars)
        _n = len(_chars)
        _ent = -sum((v / _n) * log2(v / _n) for v in _c.values())
        _vowels = sum(1 for ch in _chars if ch in "aeiou")
        _vowel_ratio = _vowels / max(_n, 1)
        if _ent >= 3.8 and _vowel_ratio < 0.25:
            score += 3
            reasons.append(
                "Domain name has high entropy and low vowel ratio — consistent "
                "with a DGA-generated or algorithmically-constructed domain"
            )

    # --- C2 beacon path pattern (DEF-002 fix) ---
    # Common malware C2 stager paths combined with version/ID query params.
    _c2_path_patterns = {
        "gate.php", "panel.php", "bot.php", "check.php", "task.php",
        "connect.php", "ping.php", "beacon.php", "/gate", "/bot", "/c2",
        "/payload", "/stager", "/checkin",
    }
    _c2_query_params = {"id=", "ver=", "uid=", "hwid=", "bid=", "cid=", "os="}
    _path_lc = (_parsed_ec.path or "").lower()
    _query_lc = (_parsed_ec.query or "").lower()
    _c2_path_hit = any(pat in _path_lc for pat in _c2_path_patterns)
    _c2_query_hit = sum(1 for p in _c2_query_params if p in _query_lc)
    if _c2_path_hit and _c2_query_hit >= 2:
        score += 3
        reasons.append(
            "URL path and query string match a C2 beacon pattern "
            "(known malware gate/check endpoint with ID/version parameters)"
        )

    # --- High-risk .zip TLD ---
    _hostname_ec = (_parsed_ec.hostname or "").lower().rstrip(".")
    if _hostname_ec.endswith(".zip"):
        score += 3
        reasons.append("Domain uses the high-risk .zip TLD")

    # --- Non-standard port ---
    # Only 80 (HTTP) and 443 (HTTPS) are considered standard production ports.
    _port = _parsed_ec.port
    _std_ports = {80, 443}
    _has_nonstandard_port = bool(_port and _port not in _std_ports)
    if _has_nonstandard_port:
        score += 3
        reasons.append(f"URL uses a non-standard port ({_port})")

    # --- FIX-05: Compound C2 rule — script extension + non-standard port ---
    # Both signals together are a strong C2 staging pattern (e.g. /stage2.ps1:4444).
    _script_exts = {".ps1", ".bat", ".cmd", ".vbs", ".sh", ".py"}
    _has_script_ext = any(_path_lower.endswith(ext) for ext in _script_exts)
    if _has_script_ext and _has_nonstandard_port:
        score += 4
        reasons.append("C2 staging pattern: script file served on a non-standard port")

    # --- FIX-06: Injection pattern scanner for query parameters ---
    # Detects SQL injection, path traversal, and command injection in query values.
    _injection_patterns = [
        r"'\s*(or|and|union|select|drop|insert|exec|update|delete)\b",
        r"\.\.[/\\]",
        r"(cmd\.exe|/bin/sh|/etc/passwd|/etc/shadow)",
        r"%27|%3c|%3e|%00",
    ]
    _inj_query = (_parsed_ec.query or "") + (_parsed_ec.path or "")
    _inj_found = sum(
        1 for pat in _injection_patterns
        if re.search(pat, _inj_query, flags=re.IGNORECASE)
    )
    if _inj_found >= 2:
        score += 4
        reasons.append("URL contains multiple injection-pattern indicators")
    elif _inj_found == 1:
        score += 3
        reasons.append("URL contains a possible injection-pattern indicator")

    score = min(score, 20)
    return (score, reasons)


# ============================================================
# FINAL CLASSIFICATION
# ============================================================

def classify_url(
    ml_probability: float,
    security_score: int,
    features: Dict[str, Any],
    trusted_domain: bool = False,
    structural_danger: bool = False,
    hosting_platform: bool = False,
) -> str:
    """Apply the V7.4 hybrid production decision policy.

    Trusted legitimate domains are checked first. For unknown domains,
    strong structural evidence and brand impersonation are given priority
    over the ML score so that clear phishing patterns are not left merely
    as SUSPICIOUS.
    """
    ml_probability = _clamp(ml_probability)
    brand_impersonation = bool(_get_feature_value(features, "brand_impersonation"))

    # 0. FIX-02: Hard-block javascript: and data: schemes unconditionally.
    # These schemes have zero legitimate use in browser-navigated URLs and must
    # be blocked regardless of ML confidence or security score.
    if (
        _get_feature_value(features, "has_javascript")
        or _get_feature_value(features, "has_data_scheme")
    ):
        return "MALICIOUS"

    # 1. Trusted domain safeguard.
    if trusted_domain and not structural_danger:
        return "SAFE"

    # FIX-01: Hosting-platform cap applied BEFORE any ML escalation path.
    # A URL published on a hosting platform (Firebase, Vercel, Netlify, Replit,
    # GitHub Pages, AWS S3, etc.) should never automatically become MALICIOUS
    # based solely on ML confidence and keyword signals, because the platform
    # itself is not malicious — only the user-published content may be.
    # Exception: structural_danger=True (IP address, @ symbol, Punycode) confirms
    # a real exploit at the network layer and overrides the hosting-platform cap.
    if hosting_platform and not structural_danger:
        return "SUSPICIOUS"

    # 2. Strong structural danger.
    if structural_danger and (
        ml_probability >= DECISION_THRESHOLDS["ml_structural"]
        or security_score >= DECISION_THRESHOLDS["security_malicious"]
    ):
        return "MALICIOUS"

    # 3. Brand impersonation + strong security evidence.
    if (
        not trusted_domain
        and brand_impersonation
        and security_score >= DECISION_THRESHOLDS["security_malicious"]
    ):
        return "MALICIOUS"

    # 4. Very high ML + moderate security evidence.
    if (
        ml_probability >= DECISION_THRESHOLDS["ml_very_high"]
        and security_score >= DECISION_THRESHOLDS["security_moderate"]
    ):
        return "MALICIOUS"

    # 5. High ML + strong security evidence.
    if (
        ml_probability >= DECISION_THRESHOLDS["ml_high"]
        and security_score >= DECISION_THRESHOLDS["security_malicious"]
    ):
        return "MALICIOUS"

    # 6. Brand impersonation + ML confidence.
    if (
        not trusted_domain
        and brand_impersonation
        and ml_probability >= DECISION_THRESHOLDS["ml_brand"]
    ):
        return "MALICIOUS"

    # 7. Very high ML probability with some security evidence.
    if (
        not trusted_domain
        and ml_probability >= DECISION_THRESHOLDS["ml_very_high"]
        and security_score >= DECISION_THRESHOLDS["security_suspicious"]
    ):
        return "MALICIOUS"

    # 7b. DEF-007: Moderate ML + strong accumulated security evidence.
    # Covers C2 staging URLs where ML lands in the 65–84% range but the rule
    # engine has accumulated strong compound signals (script+port, etc.).
    if (
        not trusted_domain
        and ml_probability >= 0.65
        and security_score >= DECISION_THRESHOLDS["security_malicious"]
    ):
        return "MALICIOUS"

    # 8. @ symbol in authority — well-known browser-spoofing technique.
    # WARN-002 fix: escalate to MALICIOUS instead of leaving at SUSPICIOUS.
    if (
        not trusted_domain
        and bool(_get_feature_value(features, "has_at_symbol"))
        and security_score >= DECISION_THRESHOLDS["security_suspicious"]
    ):
        return "MALICIOUS"

    # 9. Suspicious.
    if (
        ml_probability >= DECISION_THRESHOLDS["ml_suspicious"]
        or security_score >= DECISION_THRESHOLDS["security_suspicious"]
    ):
        return "SUSPICIOUS"

    # 9b. INCONCLUSIVE: ML probability is in the uncertain band (0.35–0.49)
    # This fires AFTER the SUSPICIOUS check so it only catches the sub-threshold
    # range (0.35–0.49). Returning SAFE here would be overconfident — the model
    # genuinely cannot decide.
    if (
        DECISION_THRESHOLDS["uncertain_prob_low"] <= ml_probability < DECISION_THRESHOLDS["ml_suspicious"]
        and security_score < DECISION_THRESHOLDS["security_suspicious"]
        and not structural_danger
        and not brand_impersonation
    ):
        return "INCONCLUSIVE"

    # 10. Safe.
    return "SAFE"


# ============================================================
# RISK SCORE
# ============================================================

def calculate_risk_score(
    ml_probability: float,
    security_score: int,
    status: str,
    threat_score: "float | None" = None,
) -> int:
    """Calculate a status-consistent risk score.

    Uses the transparent weighted formula:
        R = w_ml · M  +  w_threat · T  +  w_domain · D

    When threat_score is None (no threat feed match / feed unavailable),
    the threat weight is redistributed to ml and domain proportionally
    instead of using T=0 which would deflate the score unfairly.

    Weights come from config.py (env-overridable):
        w_ml     = RISK_WEIGHT_ML     (default 0.50)
        w_threat = RISK_WEIGHT_THREAT (default 0.30)
        w_domain = RISK_WEIGHT_DOMAIN (default 0.20)
    """
    ml_probability = _clamp(ml_probability)

    # Base weights from config
    w_ml     = max(0.0, settings.risk_weight_ml)
    w_threat = max(0.0, settings.risk_weight_threat)
    w_domain = max(0.0, settings.risk_weight_domain)

    # M: ML component (0-100)
    M = ml_probability * 100.0

    # D: Domain indicator risk — convert security_score (0-20) to 0-100 scale
    D = min(max(float(security_score), 0.0), 20.0) / 20.0 * 100.0

    if threat_score is None:
        # Renormalize: redistribute threat weight across ml + domain proportionally
        # so absence of a threat feed hit doesn't artificially lower the score.
        total_w = (w_ml + w_domain) or 1.0
        w_ml_n  = w_ml  / total_w
        w_dom_n = w_domain / total_w
        weighted = w_ml_n * M + w_dom_n * D
    else:
        # T: Threat intelligence component (0-100)
        T = float(max(0.0, min(100.0, threat_score)))
        total_w = w_ml + w_threat + w_domain or 1.0
        w_ml_n  = w_ml    / total_w
        w_thr_n = w_threat / total_w
        w_dom_n = w_domain / total_w
        weighted = w_ml_n * M + w_thr_n * T + w_dom_n * D

    if status == "MALICIOUS":
        # Keep useful variation within 85-100
        T_val = float(threat_score) if threat_score is not None else 0.0
        confidence = max(ml_probability, D / 100.0, T_val / 100.0)
        risk = DECISION_THRESHOLDS["malicious_min_score"] + 15.0 * confidence
        return int(round(min(
            DECISION_THRESHOLDS["malicious_max_score"],
            max(float(DECISION_THRESHOLDS["malicious_min_score"]), risk),
        )))

    if status == "INCONCLUSIVE":
        # Clamp into the uncertain band 40-55
        risk = max(40.0, min(55.0, weighted))
        return int(round(risk))

    if status == "SUSPICIOUS":
        risk = max(float(DECISION_THRESHOLDS["suspicious_min_score"]), min(float(DECISION_THRESHOLDS["suspicious_max_score"]), weighted))
    else:
        risk = min(weighted, float(DECISION_THRESHOLDS["safe_max_score"]))

    return int(round(max(0.0, min(100.0, risk))))


# ============================================================
# MAIN PREDICTION FUNCTION
# ============================================================

def normalize_url_for_analysis(url: str) -> str:
    """Add HTTPS to bare hostnames so equivalent URL inputs are parsed consistently."""
    value = url.strip()
    if not value:
        return value

    lower_value = value.lower()

    if lower_value.startswith("//"):
        return "https:" + value

    if lower_value.startswith(("http://", "https://")):
        return value

    # Preserve explicit non-HTTP schemes rather than treating them as hostnames.
    if "://" in value or lower_value.startswith((
        "mailto:", "javascript:", "data:", "file:",
        "chrome:", "chrome-extension:", "edge:", "about:",
        "view-source:", "ftp:",
    )):
        return value

    return "https://" + value


def predict_url(url: str) -> Dict[str, Any]:
    """Analyze a URL using V7.4 Random Forest + security evidence +
    trusted-domain safeguard + V7.4 hybrid decision policy.
    """
    # --- Input validation ---
    if not isinstance(url, str):
        raise TypeError("URL must be a string.")

    url = url.strip()
    if not url:
        raise ValueError("URL cannot be empty.")

    # Normalize bare hostnames before feature extraction.
    url = normalize_url_for_analysis(url)

    # --- Extract V6 features ---
    features = extract_url_features(url)
    features = _derive_rule_features(url, features)

    # --- Build feature vector ---
    feature_vector = [
        _safe_float(features.get(name, 0)) for name in FEATURE_NAMES
    ]
    X = np.array([feature_vector], dtype=float)

    # --- V7.4 Random Forest ---
    rf_probabilities = RF_MODEL.predict_proba(X)[0]
    rf_probability = float(rf_probabilities[1])

    # V7.4 is RF-only. Keep ensemble/calibration variable names for
    # backward API compatibility, but use the RF probability directly.
    raw_probability = _clamp(rf_probability)
    calibrated_probability = raw_probability

    # --- Security evidence ---
    security_score, security_reasons = calculate_security_evidence(url, features)

    # --- URL hostname / registered domain ---
    parsed_url = urlparse(url)
    hostname = (parsed_url.hostname or "").lower()
    registered_domain = get_registered_domain(hostname)

    # --- Trusted domain ---
    trusted_domain = is_trusted_registered_domain(hostname)

    # --- Strong structural danger ---
    structural_danger = has_strong_security_indicator(security_score, features, url=url)

    # --- Trusted domain override ---
    trusted_domain_override = trusted_domain and not structural_danger
    trusted_domain_name = registered_domain if trusted_domain else None

    # --- Hosting platform detection ---
    hosting_platform_content = is_hosting_domain(hostname)

    # --- Final V7.4 hybrid classification ---
    # hosting_platform is passed into classify_url() so the cap is applied
    # BEFORE ML escalation paths (FIX-01), not as a post-classification override.
    status = classify_url(
        calibrated_probability,
        security_score,
        features,
        trusted_domain=trusted_domain,
        structural_danger=structural_danger,
        hosting_platform=hosting_platform_content,
    )

    # FIX-04 post-classification floor: open-redirect on a non-trusted domain
    # must never receive a SAFE verdict, even if score and ML are both low.
    _parsed_floor = urlsplit(url)
    _query_floor = (_parsed_floor.query or "").lower()
    _redirect_params_floor = {
        "next=http", "next=https", "redirect=http", "redirect=https",
        "url=http", "url=https", "goto=http", "goto=https",
        "return=http", "return=https", "returnurl=http", "returnurl=https",
    }
    if (
        status == "SAFE"
        and not trusted_domain
        and any(p in _query_floor for p in _redirect_params_floor)
    ):
        status = "SUSPICIOUS"

    # --- Risk / safety scores ---
    risk_score = calculate_risk_score(calibrated_probability, security_score, status)

    if trusted_domain_override:
        risk_score = min(risk_score, 20)

    safety_score = max(0, min(100, 100 - risk_score))

    # --- Reasons ---
    reasons = list(security_reasons)

    if hosting_platform_content:
        reasons.insert(0, (
            "Hosting-platform URL may contain user-published content; "
            "it is not automatically trusted and needs caution"
        ))

    if trusted_domain_override:
        reasons.insert(0, (
            f"Trusted-domain safeguard recognized {registered_domain} "
            "as a trusted legitimate domain"
        ))
    elif status == "MALICIOUS":
        if calibrated_probability >= DECISION_THRESHOLDS["ml_very_high"]:
            reasons.insert(0, "Machine learning model gives very high phishing probability")
        else:
            reasons.insert(0, "Machine learning model gives high phishing probability")
    elif status == "SUSPICIOUS":
        if calibrated_probability >= DECISION_THRESHOLDS["ml_binary"]:
            reasons.insert(0, "Machine learning model detected suspicious characteristics")
        else:
            reasons.insert(0, "URL contains security characteristics requiring caution")
    elif status == "INCONCLUSIVE":
        reasons.insert(0, (
            "ML confidence is in the uncertain range (35–65%) with no strong structural "
            "indicators — the system cannot make a definitive safe/unsafe determination. "
            "Treat with caution."
        ))
    elif status == "SAFE" and not reasons:
        reasons.append("No strong malicious indicators were detected")

    # De-duplicate reasons (preserve order).
    reasons = list(dict.fromkeys(str(r) for r in reasons))

    # --- API-compatible ML values ---
    phishing_probability = round(calibrated_probability * 100, 2)
    legitimate_probability = round((1.0 - calibrated_probability) * 100, 2)
    raw_phishing_probability = round(raw_probability * 100, 2)
    rf_phishing_probability = round(rf_probability * 100, 2)
    char_phishing_probability = 0.0

    # --- ML-only binary prediction ---
    if calibrated_probability >= DECISION_THRESHOLDS["ml_binary"]:
        ml_prediction = "PHISHING"
        ml_prediction_code = 1
    else:
        ml_prediction = "LEGITIMATE"
        ml_prediction_code = 0

    # --- ML risk score ---
    ml_risk_score = max(0, min(100, int(round(calibrated_probability * 100))))

    # --- ML risk level ---
    if calibrated_probability >= DECISION_THRESHOLDS["ml_high"]:
        ml_risk_level = "MALICIOUS"
    elif calibrated_probability >= DECISION_THRESHOLDS["ml_suspicious"]:
        ml_risk_level = "SUSPICIOUS"
    else:
        ml_risk_level = "SAFE"

    # --- Trusted domain explanation ---
    if trusted_domain:
        if trusted_domain_override:
            trusted_domain_reason = "Known legitimate registered domain"
        else:
            trusted_domain_reason = (
                "Known domain contains strong structural security indicators"
            )
    else:
        trusted_domain_reason = None

    # --- Return result ---
    return {
        # Basic result
        "url": url,
        "status": status,
        "prediction": ml_prediction,
        "prediction_code": ml_prediction_code,
        "risk_level": status,
        "risk_score": risk_score,
        "safety_score": safety_score,
        # ML probabilities
        "ml_probability": phishing_probability,
        "ml_phishing_probability": phishing_probability,
        "ml_phishing_probability_percent": phishing_probability,
        "ml_legitimate_probability": legitimate_probability,
        "ml_legitimate_probability_percent": legitimate_probability,
        "raw_ml_probability": raw_phishing_probability,
        "raw_phishing_probability": raw_phishing_probability,
        "ensemble_phishing_probability": raw_phishing_probability,
        # Individual model probabilities
        "rf_probability": rf_phishing_probability,
        "rf_phishing_probability_percent": rf_phishing_probability,
        "char_probability": char_phishing_probability,
        "char_phishing_probability_percent": char_phishing_probability,
        # ML prediction
        "ml_prediction": ml_prediction,
        "ml_prediction_code": ml_prediction_code,
        "ml_risk_score": ml_risk_score,
        "ml_risk_level": ml_risk_level,
        # Security evidence
        "security_score": security_score,
        "security_evidence_score": security_score,
        # Reasons
        "reasons": reasons,
        # Features
        "features": features,
        "ml_features": features,
        # Model information
        "model_version": "V7.4",
        "model_feature_count": len(FEATURE_NAMES),
        "feature_count": len(FEATURE_NAMES),
        "model_type": "RandomForestClassifier",
        "model": {
            "name": "URL Detection Model V7.4",
            "version": "v7.4",
            "feature_count": len(FEATURE_NAMES),
            "rf_weight": 1.0,
            "char_weight": 0.0,
            "malicious_threshold": MALICIOUS_THRESHOLD,
            "model_type": "RandomForestClassifier",
        },
        # Trusted domain information
        "hostname": hostname,
        "registered_domain": registered_domain,
        "trusted_domain": trusted_domain,
        "trusted_domain_override": trusted_domain_override,
        "trusted_registered_domain": registered_domain if trusted_domain else None,
        "trusted_domain_reason": trusted_domain_reason,
        "trusted_domain_name": trusted_domain_name,
        "structural_danger": structural_danger,
        # Engine information
        "analysis_engine": (
            "Rule-Based + Machine Learning + "
            "V7.4 Random Forest + Trusted-Domain Safeguard"
        ),
    }


# ============================================================
# TEST MODE
# ============================================================

if __name__ == "__main__":
    test_urls = [
        # Legitimate - common
        "https://www.google.com",
        "https://www.google.com/search?q=superbase",
        "https://github.com",
        "https://developer.mozilla.org",
        "https://learn.microsoft.com",
        "https://www.kaggle.com",
        "https://www.unstop.com",
        "https://upskill.tutedude.com/dashboard/",
        "https://chatgpt.com/",
        "https://openai.com/",
        "https://www.youtube.com",
        "https://www.amazon.com",
        "https://www.linkedin.com",
        "https://stackoverflow.com",
        "https://www.python.org",
        # Long / complex legitimate URLs
        "https://chatgpt.com/c/6a9be5d0-1864-83ee-8a46-8dc86ee59881",
        "https://unstop.com/auth/login?returnUrl=%2F",
        "https://upskill.tutedude.com/dashboard/",
        # Clear phishing / impersonation
        "https://google-login-security.com/verify",
        "https://paypal-account-verification.com",
        "https://microsoft-security-alert.com",
        "https://apple-id-verification.com",
        "https://amazon-account-security.com",
        "https://secure-facebook-login.com",
        "https://instagram-security-check.com",
        "https://netflix-account-confirmation.com",
        # Suspicious
        "https://account-security-update.com",
        # Structural phishing
        "http://192.168.1.10/login/verify",
    ]

    print("=" * 75)
    print("REAL-TIME MALICIOUS & PHISHING URL DETECTION")
    print("MODEL: V7.4")
    print("=" * 75)
    print(f"Model path  : {MODEL_PATH}")
    print(f"Features    : {len(FEATURE_NAMES)}")
    print("RF Weight   : 1.0")
    print("Char Weight : 0.0")
    print("=" * 75)

    for url in test_urls:
        result = predict_url(url)
        print(f"\nURL    : {url}")
        print(f"Status : {result['status']}")
        print(f"Risk   : {result['risk_score']}")
        print(f"ML P   : {result['ml_phishing_probability']}%")
        print(f"Sec    : {result['security_evidence_score']}")
        if result["reasons"]:
            print("Reasons:")
            for r in result["reasons"][:3]:
                print(f"  - {r}")

    print("\n" + "=" * 75)
    print("TEST COMPLETED")
    print("=" * 75)
