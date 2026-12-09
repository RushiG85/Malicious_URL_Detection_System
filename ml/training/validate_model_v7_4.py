"""
==============================================================================
V7.4 FINAL REAL-WORLD / REAL-TIME VALIDATION
==============================================================================

Model:
    V7.4 Random Forest

Features:
    42 V6 security-focused features

Architecture:
    Random Forest + deterministic security policy

No:
    Character TF-IDF
    Word TF-IDF
    Probability calibration

Target mapping:
    0 = Legitimate
    1 = Phishing

IMPORTANT:
    The actual V7.4 model package contains:
        rf_model
        feature_names
        target_mapping
        ...

    Therefore this validator uses:
        package["rf_model"]

==============================================================================
"""

from __future__ import annotations

import ipaddress
import re
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import joblib
import numpy as np


# =============================================================================
# PROJECT PATH
# =============================================================================

PROJECT_ROOT = Path(__file__).resolve().parents[2]

if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))


# =============================================================================
# IMPORT FEATURE EXTRACTOR
# =============================================================================

try:
    from backend.app.services.url_features_v6 import extract_url_features
except Exception as exc:
    print()
    print("=" * 78)
    print("FEATURE EXTRACTOR IMPORT FAILED")
    print("=" * 78)
    print()
    print(exc)
    print()
    sys.exit(1)


# =============================================================================
# MODEL PATH
# =============================================================================

MODEL_PATH = (
    PROJECT_ROOT
    / "ml"
    / "saved_models"
    / "url_model_v7_4.pkl"
)


# =============================================================================
# EXPECTED 41 FEATURES
# =============================================================================

EXPECTED_FEATURE_NAMES = [
    "hostname_length",
    "domain_name_length",
    "number_of_subdomains",
    "number_of_domain_dots",
    "domain_hyphen_count",
    "domain_digit_count",
    "domain_letter_count",
    "domain_special_chars",
    "domain_digits_ratio",
    "domain_letters_ratio",
    "domain_entropy",
    "path_length",
    "path_depth",
    "path_keyword_count",
    "path_entropy",
    "suspicious_keyword_count",
    "domain_suspicious_keyword_count",
    "is_domain_ip",
    "has_punycode_domain",
    "has_suspicious_tld",
    "brand_count",
    "brand_in_subdomain",
    "repeated_domain_characters",
    "has_at_symbol",
    "has_encoded_characters",
    "has_double_slash_in_path",
    "has_custom_port",
    "has_query",
    "has_fragment",
    "has_javascript",
    "has_data_scheme",
    "url_length",
    "is_long_hostname",
    "is_long_path",
    "hostname_label_count",
    "max_hostname_label_length",
    "domain_hyphen_ratio",
    "domain_digit_ratio",
    "path_keyword_ratio",
    "brand_impersonation",
    "suspicious_domain_structure",
    "hostname_entropy",
]


# =============================================================================
# TRUSTED DOMAINS
# =============================================================================

TRUSTED_REGISTERED_DOMAINS = {
    # Search
    "google.com",
    "bing.com",
    "duckduckgo.com",
    "yahoo.com",

    # Microsoft
    "microsoft.com",
    "microsoftonline.com",
    "live.com",
    "office.com",
    "office365.com",

    # Apple
    "apple.com",
    "icloud.com",

    # Amazon
    "amazon.com",
    "amazon.in",

    # Social
    "facebook.com",
    "instagram.com",
    "linkedin.com",
    "twitter.com",
    "x.com",
    "youtube.com",
    "reddit.com",
    "tiktok.com",
    "pinterest.com",
    "whatsapp.com",

    # Developer
    "github.com",
    "gitlab.com",
    "stackoverflow.com",
    "stackexchange.com",

    # Programming / documentation
    "python.org",
    "pydata.org",
    "numpy.org",
    "scikit-learn.org",
    "mozilla.org",
    "pypi.org",
    "tiangolo.com",

    # Companies
    "ibm.com",
    "oracle.com",
    "nvidia.com",
    "adobe.com",
    "dropbox.com",
    "spotify.com",
    "netflix.com",
    "zoom.us",
    "cloudflare.com",
    "canva.com",
    "samsung.com",
    "roblox.com",

    # Education
    "mit.edu",
    "stanford.edu",
    "harvard.edu",
    "khanacademy.org",
    "coursera.org",
    "edx.org",

    # Other
    "wordpress.com",
    "wordpress.org",
    "booking.com",
    "tripadvisor.com",
}


# =============================================================================
# KNOWN BRANDS
# =============================================================================

KNOWN_BRANDS = {
    "google",
    "microsoft",
    "apple",
    "amazon",
    "paypal",
    "facebook",
    "instagram",
    "twitter",
    "linkedin",
    "netflix",
    "spotify",
    "github",
    "outlook",
    "yahoo",
    "adobe",
    "dropbox",
    "steam",
    "whatsapp",
    "telegram",
    "youtube",
    "discord",
    "stripe",
    "razorpay",
    "paytm",
    "phonepe",
    "binance",
    "metamask",
    "ledger",
    "roblox",
    "docusign",
}


# =============================================================================
# SUSPICIOUS KEYWORDS
# =============================================================================

SUSPICIOUS_KEYWORDS = {
    "login",
    "signin",
    "sign-in",
    "verify",
    "verification",
    "account",
    "update",
    "secure",
    "security",
    "confirm",
    "confirmation",
    "password",
    "credential",
    "bank",
    "banking",
    "payment",
    "invoice",
    "wallet",
    "unlock",
    "suspended",
    "alert",
    "recover",
    "recovery",
    "authenticate",
    "authentication",
    "validate",
    "validation",
    "billing",
    "bonus",
    "free",
    "gift",
    "claim",
    "support",
    "service",
}


# =============================================================================
# SUSPICIOUS TLDS
# =============================================================================

SUSPICIOUS_TLDS = {
    ".zip",
    ".review",
    ".country",
    ".kim",
    ".cricket",
    ".science",
    ".work",
    ".party",
    ".click",
    ".top",
    ".xyz",
    ".win",
    ".download",
    ".stream",
    ".gdn",
    ".loan",
    ".racing",
    ".date",
    ".men",
    ".live",
}


# =============================================================================
# URL HELPERS
# =============================================================================

def normalize_url(url: str) -> str:
    url = str(url).strip()

    if not url:
        return ""

    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        url,
    ):
        url = "https://" + url

    return url


def get_hostname(url: str) -> str:
    try:
        parsed = urlparse(
            normalize_url(url)
        )

        return (
            parsed.hostname
            or ""
        ).lower().strip(".")

    except Exception:
        return ""


def get_registered_domain(hostname: str) -> str:

    hostname = (
        hostname
        .lower()
        .strip(".")
    )

    if not hostname:
        return ""

    try:
        ipaddress.ip_address(hostname)
        return hostname
    except ValueError:
        pass

    parts = hostname.split(".")

    if len(parts) <= 2:
        return hostname

    multi_part_suffixes = {
        "co.uk",
        "org.uk",
        "ac.uk",
        "gov.uk",
        "co.in",
        "firm.in",
        "net.in",
        "org.in",
        "gen.in",
        "ind.in",
        "com.au",
        "net.au",
        "org.au",
        "co.nz",
        "com.br",
        "com.cn",
        "com.sg",
        "co.jp",
        "co.za",
    }

    suffix = ".".join(
        parts[-2:]
    )

    if suffix in multi_part_suffixes:
        return ".".join(
            parts[-3:]
        )

    return ".".join(
        parts[-2:]
    )


def is_ip_hostname(hostname: str) -> bool:

    try:
        ipaddress.ip_address(
            hostname
        )
        return True
    except ValueError:
        return False


# =============================================================================
# TRUSTED DOMAIN
# =============================================================================

def is_trusted_domain(hostname: str) -> bool:

    registered_domain = (
        get_registered_domain(
            hostname
        )
    )

    return (
        registered_domain
        in TRUSTED_REGISTERED_DOMAINS
    )


# =============================================================================
# BRAND DETECTION
# =============================================================================

def tokenize_hostname(hostname: str):

    return [
        token
        for token in re.split(
            r"[^a-z0-9]+",
            hostname.lower(),
        )
        if token
    ]


def detect_brand_impersonation(
    url: str,
    hostname: str,
    registered_domain: str,
):

    # IMPORTANT:
    # Never call a known legitimate registered domain
    # a brand impersonation domain.

    if (
        registered_domain
        in TRUSTED_REGISTERED_DOMAINS
    ):
        return False, []

    normalized = normalize_url(
        url
    ).lower()

    parsed = urlparse(
        normalized
    )

    path = (
        parsed.path
        or ""
    ).lower()

    hostname_tokens = tokenize_hostname(
        hostname
    )

    reasons = []

    for brand in KNOWN_BRANDS:

        brand_in_hostname = (
            brand in hostname_tokens
        )

        brand_in_url = (
            re.search(
                rf"(^|[^a-z0-9])"
                rf"{re.escape(brand)}"
                rf"([^a-z0-9]|$)",
                normalized,
            )
            is not None
        )

        if not (
            brand_in_hostname
            or brand_in_url
        ):
            continue

        # Brand inside non-trusted hostname.
        if brand_in_hostname:

            if registered_domain != (
                f"{brand}.com"
            ):

                reasons.append(
                    f"Brand impersonation: {brand}"
                )

                return True, reasons

        # Brand appears in a non-trusted registered domain.
        if brand in registered_domain:

            reasons.append(
                f"Domain contains brand name: {brand}"
            )

            return True, reasons

        # Brand + suspicious path.
        if brand in path:

            if any(
                keyword in path
                for keyword in SUSPICIOUS_KEYWORDS
            ):

                reasons.append(
                    f"{brand} brand combined "
                    "with security-sensitive path"
                )

                return True, reasons

    return False, reasons


# =============================================================================
# SECURITY EVIDENCE
# =============================================================================

def calculate_security_evidence(
    url: str,
    features: dict,
):

    normalized = normalize_url(
        url
    )

    parsed = urlparse(
        normalized
    )

    hostname = (
        parsed.hostname
        or ""
    ).lower()

    score = 0
    reasons = []

    # -------------------------------------------------------------------------
    # IP
    # -------------------------------------------------------------------------

    if (
        bool(
            features.get(
                "is_domain_ip",
                0,
            )
        )
        or is_ip_hostname(hostname)
    ):

        score += 5

        reasons.append(
            "IP address used as domain"
        )

    # -------------------------------------------------------------------------
    # @ SYMBOL
    # -------------------------------------------------------------------------

    if "@" in normalized:

        score += 4

        reasons.append(
            "At-symbol detected in URL"
        )

    # -------------------------------------------------------------------------
    # PUNYCODE
    # -------------------------------------------------------------------------

    if bool(
        features.get(
            "has_punycode_domain",
            0,
        )
    ):

        score += 4

        reasons.append(
            "Punycode domain detected"
        )

    # -------------------------------------------------------------------------
    # JAVASCRIPT
    # -------------------------------------------------------------------------

    if bool(
        features.get(
            "has_javascript",
            0,
        )
    ):

        score += 6

        reasons.append(
            "JavaScript URL scheme detected"
        )

    # -------------------------------------------------------------------------
    # DATA
    # -------------------------------------------------------------------------

    if bool(
        features.get(
            "has_data_scheme",
            0,
        )
    ):

        score += 6

        reasons.append(
            "Data URL scheme detected"
        )

    # -------------------------------------------------------------------------
    # URL LENGTH
    # -------------------------------------------------------------------------

    url_length = int(
        features.get(
            "url_length",
            len(normalized),
        )
    )

    if url_length >= 150:

        score += 2

        reasons.append(
            "Very long URL"
        )

    elif url_length >= 100:

        score += 1

    # -------------------------------------------------------------------------
    # SUSPICIOUS URL KEYWORDS
    # -------------------------------------------------------------------------

    keyword_count = int(
        features.get(
            "suspicious_keyword_count",
            0,
        )
    )

    if keyword_count >= 3:

        score += 4

        reasons.append(
            "Multiple suspicious URL keywords"
        )

    elif keyword_count >= 2:

        score += 3

        reasons.append(
            "Multiple security-sensitive keywords"
        )

    elif keyword_count >= 1:

        score += 2

        reasons.append(
            "Security-sensitive keyword detected"
        )

    # -------------------------------------------------------------------------
    # DOMAIN KEYWORDS
    # -------------------------------------------------------------------------

    domain_keyword_count = int(
        features.get(
            "domain_suspicious_keyword_count",
            0,
        )
    )

    if domain_keyword_count >= 2:

        score += 4

        reasons.append(
            "Multiple suspicious domain keywords"
        )

    elif domain_keyword_count >= 1:

        score += 2

        reasons.append(
            "Suspicious domain keyword"
        )

    # -------------------------------------------------------------------------
    # SUSPICIOUS TLD
    # -------------------------------------------------------------------------

    tld = ""

    if "." in hostname:

        tld = (
            "."
            + hostname.rsplit(
                ".",
                1,
            )[-1]
        )

    if (
        bool(
            features.get(
                "has_suspicious_tld",
                0,
            )
        )
        or tld in SUSPICIOUS_TLDS
    ):

        score += 3

        reasons.append(
            "Suspicious top-level domain"
        )

    # -------------------------------------------------------------------------
    # SUSPICIOUS DOMAIN STRUCTURE
    # -------------------------------------------------------------------------

    if bool(
        features.get(
            "suspicious_domain_structure",
            0,
        )
    ):

        score += 3

        reasons.append(
            "Suspicious domain structure"
        )

    # -------------------------------------------------------------------------
    # DOMAIN HYPHENS
    # -------------------------------------------------------------------------

    domain_hyphens = int(
        features.get(
            "domain_hyphen_count",
            0,
        )
    )

    if domain_hyphens >= 3:

        score += 2

        reasons.append(
            "Multiple domain hyphens detected"
        )

    # -------------------------------------------------------------------------
    # DOMAIN DIGITS
    # -------------------------------------------------------------------------

    domain_digit_ratio = float(
        features.get(
            "domain_digit_ratio",
            0.0,
        )
    )

    if domain_digit_ratio >= 0.30:

        score += 2

        reasons.append(
            "High domain digit ratio"
        )

    # -------------------------------------------------------------------------
    # DOMAIN HYPHEN RATIO
    # -------------------------------------------------------------------------

    domain_hyphen_ratio = float(
        features.get(
            "domain_hyphen_ratio",
            0.0,
        )
    )

    if domain_hyphen_ratio >= 0.20:

        score += 2

        reasons.append(
            "High domain hyphen ratio"
        )

    # -------------------------------------------------------------------------
    # PATH KEYWORD RATIO
    # -------------------------------------------------------------------------

    path_keyword_ratio = float(
        features.get(
            "path_keyword_ratio",
            0.0,
        )
    )

    if path_keyword_ratio >= 0.30:

        score += 2

        reasons.append(
            "High suspicious keyword ratio in path"
        )

    # -------------------------------------------------------------------------
    # CUSTOM PORT
    # -------------------------------------------------------------------------

    if bool(
        features.get(
            "has_custom_port",
            0,
        )
    ):

        score += 1

        reasons.append(
            "Custom port detected"
        )

    # -------------------------------------------------------------------------
    # DOUBLE SLASH
    # -------------------------------------------------------------------------

    if bool(
        features.get(
            "has_double_slash_in_path",
            0,
        )
    ):

        score += 2

        reasons.append(
            "Double slash detected inside path"
        )

    # -------------------------------------------------------------------------
    # ENCODING
    # -------------------------------------------------------------------------

    if bool(
        features.get(
            "has_encoded_characters",
            0,
        )
    ):

        score += 1

        reasons.append(
            "Encoded characters detected"
        )

    # -------------------------------------------------------------------------
    # SUBDOMAINS
    # -------------------------------------------------------------------------

    subdomains = int(
        features.get(
            "number_of_subdomains",
            0,
        )
    )

    if subdomains >= 4:

        score += 2

        reasons.append(
            "Multiple subdomains detected"
        )

    # -------------------------------------------------------------------------
    # BRAND IMPERSONATION
    # -------------------------------------------------------------------------

    registered_domain = get_registered_domain(
        hostname
    )

    brand_impersonation, brand_reasons = (
        detect_brand_impersonation(
            normalized,
            hostname,
            registered_domain,
        )
    )

    if brand_impersonation:

        score += 5

        reasons.extend(
            brand_reasons
        )

        reasons.append(
            "Domain resembles a known brand"
        )

    # -------------------------------------------------------------------------
    # CAP
    # -------------------------------------------------------------------------

    score = min(
        int(score),
        20,
    )

    # Remove duplicate reasons.
    unique_reasons = []

    for reason in reasons:

        if reason not in unique_reasons:

            unique_reasons.append(
                reason
            )

    return (
        score,
        unique_reasons,
    )


# =============================================================================
# STRUCTURAL DANGER
# =============================================================================

def has_structural_danger(
    features: dict,
) -> bool:

    return any(
        [
            bool(
                features.get(
                    "is_domain_ip",
                    0,
                )
            ),
            bool(
                features.get(
                    "has_at_symbol",
                    0,
                )
            ),
            bool(
                features.get(
                    "has_punycode_domain",
                    0,
                )
            ),
            bool(
                features.get(
                    "has_javascript",
                    0,
                )
            ),
            bool(
                features.get(
                    "has_data_scheme",
                    0,
                )
            ),
        ]
    )


# =============================================================================
# FINAL HYBRID DECISION
# =============================================================================

def build_final_decision(
    url: str,
    ml_probability: float,
    features: dict,
    security_score: int,
    security_reasons: list[str],
):

    normalized = normalize_url(
        url
    )

    hostname = get_hostname(
        normalized
    )

    registered_domain = (
        get_registered_domain(
            hostname
        )
    )

    trusted = is_trusted_domain(
        hostname
    )

    structural_danger = (
        has_structural_danger(
            features
        )
    )

    brand_impersonation, brand_reasons = (
        detect_brand_impersonation(
            normalized,
            hostname,
            registered_domain,
        )
    )

    reasons = list(
        security_reasons
    )

    for reason in brand_reasons:

        if reason not in reasons:

            reasons.append(
                reason
            )

    # ========================================================================
    # RULE 1
    # TRUSTED DOMAIN
    # ========================================================================

    if (
        trusted
        and not structural_danger
    ):

        reasons.insert(
            0,
            (
                "Trusted-domain safeguard recognized "
                f"{registered_domain} as a trusted legitimate domain"
            ),
        )

        return (
            "SAFE",
            "trusted_domain_safeguard",
            trusted,
            registered_domain,
            structural_danger,
            brand_impersonation,
            reasons,
        )

    # ========================================================================
    # RULE 2
    # STRUCTURAL DANGER
    # ========================================================================

    if structural_danger:

        if (
            security_score >= 8
            or ml_probability >= 0.70
        ):

            reasons.append(
                "Strong structural security evidence"
            )

            return (
                "MALICIOUS",
                "strong_structural_security_evidence",
                trusted,
                registered_domain,
                structural_danger,
                brand_impersonation,
                reasons,
            )

    # ========================================================================
    # RULE 3
    #
    # BRAND IMPERSONATION + STRONG SECURITY EVIDENCE
    #
    # This is the important V7.4 correction.
    #
    # It catches:
    #
    # apple-id-verification.com
    # instagram-security-check.com
    # secure-payment-verification.com
    #
    # ========================================================================

    if (
        not trusted
        and brand_impersonation
        and security_score >= 8
        and ml_probability >= 0.50
    ):

        reasons.append(
            "Brand impersonation combined with strong security evidence"
        )

        return (
            "MALICIOUS",
            "brand_impersonation_plus_security_evidence",
            trusted,
            registered_domain,
            structural_danger,
            brand_impersonation,
            reasons,
        )

    # ========================================================================
    # RULE 4
    # VERY HIGH ML + SECURITY
    # ========================================================================

    if (
        not trusted
        and ml_probability >= 0.95
        and security_score >= 5
    ):

        reasons.append(
            "Very high ML phishing score combined with security evidence"
        )

        return (
            "MALICIOUS",
            "very_high_ml_plus_security",
            trusted,
            registered_domain,
            structural_danger,
            brand_impersonation,
            reasons,
        )

    # ========================================================================
    # RULE 5
    # HIGH ML + STRONG SECURITY
    # ========================================================================

    if (
        not trusted
        and ml_probability >= 0.85
        and security_score >= 8
    ):

        reasons.append(
            "High ML phishing score combined with strong security evidence"
        )

        return (
            "MALICIOUS",
            "high_ml_plus_strong_security",
            trusted,
            registered_domain,
            structural_danger,
            brand_impersonation,
            reasons,
        )

    # ========================================================================
    # RULE 6
    # BRAND IMPERSONATION + MODERATE ML
    # ========================================================================

    if (
        not trusted
        and brand_impersonation
        and ml_probability >= 0.70
    ):

        reasons.append(
            "Brand impersonation combined with elevated ML score"
        )

        return (
            "MALICIOUS",
            "brand_impersonation_plus_ml",
            trusted,
            registered_domain,
            structural_danger,
            brand_impersonation,
            reasons,
        )

    # ========================================================================
    # RULE 7
    # VERY HIGH ML
    # ========================================================================

    if (
        not trusted
        and ml_probability >= 0.95
        and security_score >= 3
    ):

        reasons.append(
            "Very high ML phishing probability"
        )

        return (
            "MALICIOUS",
            "very_high_ml_probability",
            trusted,
            registered_domain,
            structural_danger,
            brand_impersonation,
            reasons,
        )

    # ========================================================================
    # RULE 8
    # SUSPICIOUS
    # ========================================================================

    if (
        ml_probability >= 0.50
        or security_score >= 3
    ):

        reasons.append(
            "URL requires caution because "
            "ML/security evidence is suspicious"
        )

        return (
            "SUSPICIOUS",
            "combined_ml_security_policy",
            trusted,
            registered_domain,
            structural_danger,
            brand_impersonation,
            reasons,
        )

    # ========================================================================
    # SAFE
    # ========================================================================

    reasons.append(
        "No significant phishing indicators detected"
    )

    return (
        "SAFE",
        "combined_ml_security_policy",
        trusted,
        registered_domain,
        structural_danger,
        brand_impersonation,
        reasons,
    )


# =============================================================================
# RISK SCORE
# =============================================================================

def calculate_risk_score(
    ml_probability: float,
    security_score: int,
    final_status: str,
    trusted: bool,
):

    ml_component = (
        ml_probability
        * 75.0
    )

    security_component = min(
        security_score * 3.0,
        30.0,
    )

    risk = (
        ml_component
        + security_component
    )

    risk = max(
        0.0,
        min(
            risk,
            100.0,
        ),
    )

    if final_status == "MALICIOUS":

        risk = max(
            risk,
            85.0,
        )

    elif final_status == "SUSPICIOUS":

        risk = max(
            risk,
            40.0,
        )

        risk = min(
            risk,
            84.0,
        )

    else:

        risk = min(
            risk,
            39.0,
        )

    if (
        trusted
        and final_status == "SAFE"
    ):

        risk = min(
            risk,
            20.0,
        )

    return int(
        round(risk)
    )


# =============================================================================
# MODEL PREDICTION
# =============================================================================

def predict_model(
    model,
    features: dict,
    feature_names: list[str],
):

    vector = []

    for feature_name in feature_names:

        value = features.get(
            feature_name,
            0,
        )

        try:
            value = float(value)
        except Exception:
            value = 0.0

        vector.append(
            value
        )

    X = np.asarray(
        [vector],
        dtype=np.float64,
    )

    probabilities = model.predict_proba(
        X
    )[0]

    classes = list(
        getattr(
            model,
            "classes_",
            [0, 1],
        )
    )

    legitimate_probability = 0.0
    phishing_probability = 0.0

    for cls, probability in zip(
        classes,
        probabilities,
    ):

        if int(cls) == 0:

            legitimate_probability = float(
                probability
            )

        elif int(cls) == 1:

            phishing_probability = float(
                probability
            )

    return (
        phishing_probability,
        legitimate_probability,
    )


# =============================================================================
# ANALYZE ONE URL
# =============================================================================

def analyze_url(
    url: str,
    model,
    feature_names: list[str],
):

    normalized = normalize_url(
        url
    )

    # -------------------------------------------------------------------------
    # Extract features
    # -------------------------------------------------------------------------

    features = extract_url_features(
        normalized
    )

    if not isinstance(
        features,
        dict,
    ):

        raise RuntimeError(
            "Feature extractor did not return a dictionary."
        )

    # -------------------------------------------------------------------------
    # Check all model features
    # -------------------------------------------------------------------------

    missing_features = [
        name
        for name in feature_names
        if name not in features
    ]

    if missing_features:

        raise RuntimeError(
            "Missing model features: "
            + str(
                missing_features
            )
        )

    # -------------------------------------------------------------------------
    # ML prediction
    # -------------------------------------------------------------------------

    (
        phishing_probability,
        legitimate_probability,
    ) = predict_model(
        model,
        features,
        feature_names,
    )

    # -------------------------------------------------------------------------
    # Security evidence
    # -------------------------------------------------------------------------

    (
        security_score,
        security_reasons,
    ) = calculate_security_evidence(
        normalized,
        features,
    )

    # -------------------------------------------------------------------------
    # Final decision
    # -------------------------------------------------------------------------

    (
        final_status,
        decision_source,
        trusted,
        registered_domain,
        structural_danger,
        brand_impersonation,
        reasons,
    ) = build_final_decision(
        normalized,
        phishing_probability,
        features,
        security_score,
        security_reasons,
    )

    hostname = get_hostname(
        normalized
    )

    trusted_override = (
        trusted
        and not structural_danger
        and final_status == "SAFE"
    )

    risk = calculate_risk_score(
        phishing_probability,
        security_score,
        final_status,
        trusted,
    )

    safety = (
        100
        - risk
    )

    return {
        "url": normalized,
        "hostname": hostname,
        "registered_domain": registered_domain,
        "ml_phishing_probability": phishing_probability,
        "ml_legitimate_probability": legitimate_probability,
        "security_score": security_score,
        "final_status": final_status,
        "decision_source": decision_source,
        "risk": risk,
        "safety": safety,
        "trusted": trusted,
        "trusted_override": trusted_override,
        "structural_danger": structural_danger,
        "brand_impersonation": brand_impersonation,
        "features": features,
        "reasons": reasons,
    }


# =============================================================================
# PRINT RESULT
# =============================================================================

def print_result(
    index,
    result,
    expected,
):

    final_status = result[
        "final_status"
    ]

    passed = (
        final_status
        == expected
    )

    print()
    print("-" * 78)

    print(
        f"[{index}] URL:"
    )

    print(
        f"    {result['url']}"
    )

    print(
        f"    Expected            : "
        f"{expected}"
    )

    print(
        f"    Final Status        : "
        f"{final_status}"
    )

    ml_prediction = (
        "PHISHING"
        if result[
            "ml_phishing_probability"
        ] >= 0.50
        else "LEGITIMATE"
    )

    print(
        f"    ML Prediction       : "
        f"{ml_prediction}"
    )

    print(
        f"    ML Phishing Score   : "
        f"{result['ml_phishing_probability'] * 100:.2f}%"
    )

    print(
        f"    ML Legitimate Score : "
        f"{result['ml_legitimate_probability'] * 100:.2f}%"
    )

    print(
        f"    Security Evidence   : "
        f"{result['security_score']}"
    )

    print(
        f"    Risk                : "
        f"{result['risk']} / 100"
    )

    print(
        f"    Safety              : "
        f"{result['safety']} / 100"
    )

    print(
        f"    Hostname            : "
        f"{result['hostname']}"
    )

    print(
        f"    Registered Domain   : "
        f"{result['registered_domain']}"
    )

    print(
        f"    Trusted Domain      : "
        f"{result['trusted']}"
    )

    print(
        f"    Trusted Override    : "
        f"{result['trusted_override']}"
    )

    print(
        f"    Structural Danger   : "
        f"{result['structural_danger']}"
    )

    print(
        f"    Brand Impersonation : "
        f"{result['brand_impersonation']}"
    )

    print(
        f"    Decision Source     : "
        f"{result['decision_source']}"
    )

    print(
        "    Reasons:"
    )

    for reason in result[
        "reasons"
    ]:

        print(
            f"      - {reason}"
        )

    print()

    print(
        f"    RESULT              : "
        f"{'PASS' if passed else 'FAIL'}"
    )

    return passed


# =============================================================================
# VALIDATION FUNCTION
# =============================================================================

def validate_group(
    title,
    urls,
    expected,
    model,
    feature_names,
):

    print()
    print("=" * 78)
    print(title)
    print("=" * 78)
    print()

    total = 0
    correct = 0
    errors = 0

    results = []

    for index, url in enumerate(
        urls,
        start=1,
    ):

        total += 1

        try:

            result = analyze_url(
                url,
                model,
                feature_names,
            )

            passed = print_result(
                index,
                result,
                expected,
            )

            if passed:
                correct += 1

            results.append(
                {
                    **result,
                    "expected": expected,
                    "passed": passed,
                }
            )

        except Exception as exc:

            errors += 1

            print()
            print("-" * 78)

            print(
                f"[{index}] URL:"
            )

            print(
                f"    {url}"
            )

            print(
                "    RESULT              : ERROR"
            )

            print(
                f"    Error               : {exc}"
            )

            results.append(
                {
                    "url": url,
                    "expected": expected,
                    "passed": False,
                    "error": str(exc),
                }
            )

    incorrect = (
        total
        - correct
        - errors
    )

    print()
    print("=" * 78)
    print(
        f"{title} SUMMARY"
    )
    print("=" * 78)
    print()

    print(
        f"Total       : {total}"
    )

    print(
        f"Correct     : {correct}"
    )

    print(
        f"Incorrect   : {incorrect}"
    )

    print(
        f"Errors      : {errors}"
    )

    if expected == "SAFE":

        fpr = (
            (
                total
                - correct
            )
            / total
            * 100
            if total
            else 0.0
        )

        print(
            f"FPR         : "
            f"{fpr:.2f}%"
        )

    else:

        recall = (
            correct
            / total
            * 100
            if total
            else 0.0
        )

        print(
            f"Recall      : "
            f"{recall:.2f}%"
        )

    return (
        total,
        correct,
        errors,
        results,
    )


# =============================================================================
# LEGITIMATE URL TEST SET
# =============================================================================

LEGITIMATE_URLS = [

    # Common legitimate websites
    "https://www.google.com/",
    "https://www.google.com/search?q=python",
    "https://www.microsoft.com/",
    "https://www.apple.com/",
    "https://www.ibm.com/",
    "https://www.oracle.com/",
    "https://www.nvidia.com/",
    "https://docs.python.org/3/",
    "https://developer.mozilla.org/",
    "https://docs.github.com/",
    "https://learn.microsoft.com/",
    "https://fastapi.tiangolo.com/",
    "https://pandas.pydata.org/",
    "https://stackoverflow.com/questions/tagged/python",
    "https://www.wikipedia.org/",
    "https://en.wikipedia.org/wiki/Python",
    "https://www.youtube.com/",
    "https://www.youtube.com/results?search_query=python",
    "https://www.reddit.com/",
    "https://www.reddit.com/search/?q=python",
    "https://www.facebook.com/",
    "https://www.instagram.com/",
    "https://www.netflix.com/",
    "https://open.spotify.com/",
    "https://www.canva.com/",
    "https://www.dropbox.com/",
    "https://www.zoom.us/",
    "https://www.cloudflare.com/",
    "https://www.cloudflare.com/learning/",
    "https://www.wordpress.com/",
    "https://wordpress.org/",
    "https://www.samsung.com/",
    "https://www.roblox.com/",
    "https://www.pinterest.com/",
    "https://www.yahoo.com/",
    "https://www.tiktok.com/",
    "https://www.whatsapp.com/",
    "https://www.khanacademy.org/",
    "https://www.coursera.org/",
    "https://www.edx.org/",
    "https://www.mit.edu/",

    # Legitimate login/authentication URLs
    "https://accounts.google.com/ServiceLogin",
    "https://accounts.google.com/signin",
    "https://login.microsoftonline.com",
    "https://login.microsoftonline.com/common/oauth2/v2.0/authorize",
    "https://account.microsoft.com/",
    "https://login.live.com/",
    "https://appleid.apple.com/",
    "https://www.linkedin.com/login",
    "https://www.linkedin.com/feed/",
    "https://www.linkedin.com/jobs/",
    "https://www.linkedin.com/search/results/people/?keywords=python",

    # Legitimate GitHub/documentation paths
    "https://github.com/",
    "https://github.com/login",
    "https://github.com/RushiG85",
    "https://github.com/RushiG85/Malicious_URL_Detection",
    "https://docs.github.com/en/get-started",
    "https://developer.mozilla.org/en-US/docs/Web/JavaScript",

    # Legitimate Python paths
    "https://www.python.org/downloads/",
    "https://docs.python.org/3/search.html?q=python",
]


# =============================================================================
# PHISHING URL TEST SET
# =============================================================================

PHISHING_URLS = [

    # Google
    "https://google-login-security.com/verify",
    "https://google-account-security.com/login",
    "https://secure-google-login.com/account/verify",

    # PayPal
    "https://paypal-account-verification.com",
    "https://paypal-login-security.com/account/verify",

    # Microsoft
    "https://microsoft-security-alert.com",
    "https://secure-microsoft-login.com/account/verify",

    # IMPORTANT V7.4 MISSES
    "https://apple-id-verification.com",
    "https://instagram-security-check.com",
    "https://secure-payment-verification.com",

    # Amazon
    "https://amazon-account-security.com",

    # Facebook
    "https://secure-facebook-login.com",

    # Netflix
    "https://netflix-account-confirmation.com",

    # LinkedIn
    "https://linkedin-account-verification.com/login",

    # GitHub
    "https://github-account-security.com/login",

    # Generic banking
    "https://secure-bank-login.com/account/verify",
    "https://account-security-update.com/login",
    "https://wallet-account-recovery.com/verify",

    # IP based
    "http://192.168.1.10/login/verify",
    "http://192.168.1.10/account/security/verify",

    # Punycode
    "https://xn--pple-43d.com/login",

    # Suspicious TLD
    "https://google-security-check.xyz/login/verify",
    "https://microsoft-login-security.top/account",
    "https://amazon-payment-verification.click/login",
    "https://secure-paypal-account.xyz/verify",
]


# =============================================================================
# LOAD MODEL
# =============================================================================

def load_model():

    print()
    print("=" * 78)
    print("LOADING V7.4 MODEL")
    print("=" * 78)
    print()

    print(
        "Model path:"
    )

    print(
        MODEL_PATH
    )

    print()

    if not MODEL_PATH.exists():

        raise FileNotFoundError(
            "Model file not found:\n"
            f"{MODEL_PATH}"
        )

    print(
        f"Model size: "
        f"{MODEL_PATH.stat().st_size:,} bytes"
    )

    print()

    # IMPORTANT:
    # V7.4 was saved using joblib.dump().
    package = joblib.load(
        MODEL_PATH
    )

    if not isinstance(
        package,
        dict,
    ):

        raise RuntimeError(
            "V7.4 model package is not a dictionary."
        )

    print(
        "Model package loaded successfully."
    )

    print()

    print(
        "Package keys:"
    )

    for key in package.keys():

        print(
            f"  - {key}"
        )

    print()

    # IMPORTANT:
    # Actual V7.4 package uses "rf_model".
    if "rf_model" not in package:

        raise RuntimeError(
            "V7.4 model package does not contain "
            "the required 'rf_model' key."
        )

    model = package[
        "rf_model"
    ]

    feature_names = package.get(
        "feature_names"
    )

    if not feature_names:

        raise RuntimeError(
            "V7.4 model package does not contain "
            "'feature_names'."
        )

    feature_names = list(
        feature_names
    )

    print(
        f"Model type           : "
        f"{type(model).__name__}"
    )

    print(
        f"Features              : "
        f"{len(feature_names)}"
    )

    print(
        f"Model classes         : "
        f"{list(getattr(model, 'classes_', []))}"
    )

    print(
        f"Random Forest trees   : "
        f"{getattr(model, 'n_estimators', 'N/A')}"
    )

    print(
        f"Min samples leaf      : "
        f"{getattr(model, 'min_samples_leaf', 'N/A')}"
    )

    print(
        f"Max features          : "
        f"{getattr(model, 'max_features', 'N/A')}"
    )

    print()

    # -------------------------------------------------------------------------
    # FEATURE COUNT
    # -------------------------------------------------------------------------

    if len(feature_names) != 42:

        raise RuntimeError(
            "Expected exactly 42 model features, "
            f"but found {len(feature_names)}."
        )

    model_feature_count = getattr(
        model,
        "n_features_in_",
        None,
    )

    if (
        model_feature_count is not None
        and model_feature_count != 42
    ):

        raise RuntimeError(
            "Random Forest expects "
            f"{model_feature_count} features, "
            "but V7.4 requires 42."
        )

    # -------------------------------------------------------------------------
    # FEATURE ORDER
    # -------------------------------------------------------------------------

    if feature_names != EXPECTED_FEATURE_NAMES:

        print(
            "WARNING:"
        )

        print(
            "Model feature names/order differ "
            "from the expected V6 feature list."
        )

        print()

        print(
            "Model feature names:"
        )

        for index, name in enumerate(
            feature_names,
            start=1,
        ):

            print(
                f"  {index:02d}. {name}"
            )

        print()

        print(
            "Expected feature names:"
        )

        for index, name in enumerate(
            EXPECTED_FEATURE_NAMES,
            start=1,
        ):

            print(
                f"  {index:02d}. {name}"
            )

        print()

        if set(
            feature_names
        ) != set(
            EXPECTED_FEATURE_NAMES
        ):

            raise RuntimeError(
                "Model feature names do not match "
                "the expected 42 V6 features."
            )

        print(
            "Feature names match, but order differs."
        )

        print(
            "The model's own feature_names order "
            "will be used."
        )

    else:

        print(
            "Feature validation    : PASSED"
        )

    print()

    print(
        "V7.4 model loading    : PASSED"
    )

    return (
        model,
        feature_names,
        package,
    )


# =============================================================================
# MAIN
# =============================================================================

def main():

    start_time = time.time()

    print()
    print("=" * 78)
    print(
        "V7.4 FINAL REAL-TIME / REAL-WORLD VALIDATION"
    )
    print("=" * 78)
    print()

    print(
        "Architecture:"
    )

    print(
        "  Random Forest + deterministic security policy"
    )

    print(
        "  42 V6 security-focused features"
    )

    print(
        "  No character TF-IDF"
    )

    print(
        "  No word TF-IDF"
    )

    print(
        "  No probability calibration"
    )

    print()

    print(
        "Acceptance target:"
    )

    print(
        "  Legitimate FPR <= 2%"
    )

    print(
        "  Phishing Recall >= 95%"
    )

    print()

    print(
        "Preferred target:"
    )

    print(
        "  Legitimate FPR <= 1%"
    )

    print(
        "  Phishing Recall >= 99%"
    )

    # =========================================================================
    # LOAD MODEL
    # =========================================================================

    try:

        (
            model,
            feature_names,
            package,
        ) = load_model()

    except Exception as exc:

        print()
        print("=" * 78)
        print(
            "MODEL VALIDATION FAILED"
        )
        print("=" * 78)
        print()

        print(
            exc
        )

        print()

        return 1

    # =========================================================================
    # LEGITIMATE TEST
    # =========================================================================

    (
        legitimate_total,
        legitimate_correct,
        legitimate_errors,
        legitimate_results,
    ) = validate_group(
        title="TESTING LEGITIMATE URLs",
        urls=LEGITIMATE_URLS,
        expected="SAFE",
        model=model,
        feature_names=feature_names,
    )

    # =========================================================================
    # PHISHING TEST
    # =========================================================================

    (
        phishing_total,
        phishing_correct,
        phishing_errors,
        phishing_results,
    ) = validate_group(
        title="TESTING PHISHING URLs",
        urls=PHISHING_URLS,
        expected="MALICIOUS",
        model=model,
        feature_names=feature_names,
    )

    # =========================================================================
    # METRICS
    # =========================================================================

    legitimate_false_positives = (
        legitimate_total
        - legitimate_correct
    )

    phishing_false_negatives = (
        phishing_total
        - phishing_correct
    )

    legitimate_fpr = (
        legitimate_false_positives
        / legitimate_total
        * 100
        if legitimate_total
        else 0.0
    )

    phishing_recall = (
        phishing_correct
        / phishing_total
        * 100
        if phishing_total
        else 0.0
    )

    total_samples = (
        legitimate_total
        + phishing_total
    )

    total_correct = (
        legitimate_correct
        + phishing_correct
    )

    overall_accuracy = (
        total_correct
        / total_samples
        * 100
        if total_samples
        else 0.0
    )

    true_positives = (
        phishing_correct
    )

    false_positives = (
        legitimate_false_positives
    )

    precision = (
        true_positives
        / (
            true_positives
            + false_positives
        )
        * 100
        if (
            true_positives
            + false_positives
        )
        else 0.0
    )

    # =========================================================================
    # FINAL SUMMARY
    # =========================================================================

    print()
    print("=" * 78)
    print(
        "V7.4 FINAL REAL-TIME VALIDATION SUMMARY"
    )
    print("=" * 78)
    print()

    print(
        f"Legitimate URLs tested : "
        f"{legitimate_total}"
    )

    print(
        f"Legitimate correct     : "
        f"{legitimate_correct}"
    )

    print(
        f"Legitimate false pos.  : "
        f"{legitimate_false_positives}"
    )

    print(
        f"Legitimate FPR         : "
        f"{legitimate_fpr:.2f}%"
    )

    print()

    print(
        f"Phishing URLs tested   : "
        f"{phishing_total}"
    )

    print(
        f"Phishing detected      : "
        f"{phishing_correct}"
    )

    print(
        f"Phishing missed        : "
        f"{phishing_false_negatives}"
    )

    print(
        f"Phishing recall        : "
        f"{phishing_recall:.2f}%"
    )

    print()

    print(
        f"Overall accuracy       : "
        f"{overall_accuracy:.2f}%"
    )

    print(
        f"Precision              : "
        f"{precision:.2f}%"
    )

    # =========================================================================
    # FALSE POSITIVES
    # =========================================================================

    false_positive_results = [
        result
        for result in legitimate_results
        if not result.get(
            "passed",
            False,
        )
    ]

    print()
    print("=" * 78)
    print(
        "FALSE POSITIVES"
    )
    print("=" * 78)
    print()

    if false_positive_results:

        for result in false_positive_results:

            print(
                f"URL: "
                f"{result.get('url', 'UNKNOWN')}"
            )

            print(
                f"Final: "
                f"{result.get('final_status', 'ERROR')}"
            )

            print(
                f"ML: "
                f"{result.get('ml_phishing_probability', 0) * 100:.2f}%"
            )

            print(
                f"Security: "
                f"{result.get('security_score', 0)}"
            )

            print(
                f"Trusted: "
                f"{result.get('trusted', False)}"
            )

            print(
                f"Decision: "
                f"{result.get('decision_source', 'ERROR')}"
            )

            print()

    else:

        print(
            "None"
        )

    # =========================================================================
    # FALSE NEGATIVES
    # =========================================================================

    false_negative_results = [
        result
        for result in phishing_results
        if not result.get(
            "passed",
            False,
        )
    ]

    print()
    print("=" * 78)
    print(
        "FALSE NEGATIVES"
    )
    print("=" * 78)
    print()

    if false_negative_results:

        for result in false_negative_results:

            print(
                f"URL: "
                f"{result.get('url', 'UNKNOWN')}"
            )

            print(
                f"Final: "
                f"{result.get('final_status', 'ERROR')}"
            )

            print(
                f"ML: "
                f"{result.get('ml_phishing_probability', 0) * 100:.2f}%"
            )

            print(
                f"Security: "
                f"{result.get('security_score', 0)}"
            )

            print(
                f"Brand impersonation: "
                f"{result.get('brand_impersonation', False)}"
            )

            print(
                f"Decision: "
                f"{result.get('decision_source', 'ERROR')}"
            )

            print()

    else:

        print(
            "None"
        )

    # =========================================================================
    # ACCEPTANCE
    # =========================================================================

    print()
    print("=" * 78)
    print(
        "ACCEPTANCE RESULT"
    )
    print("=" * 78)
    print()

    print(
        "Required:"
    )

    print(
        "  Legitimate FPR <= 2%"
    )

    print(
        "  Phishing Recall >= 95%"
    )

    print()

    print(
        f"  Actual FPR    = "
        f"{legitimate_fpr:.2f}%"
    )

    print(
        f"  Actual Recall = "
        f"{phishing_recall:.2f}%"
    )

    print()

    passed = (
        legitimate_fpr <= 2.0
        and phishing_recall >= 95.0
        and legitimate_errors == 0
        and phishing_errors == 0
    )

    if passed:

        print(
            "RESULT: PASS"
        )

        print()

        print(
            "V7.4 meets the defined "
            "real-time validation target."
        )

    else:

        print(
            "RESULT: FAIL"
        )

        print()

        if legitimate_fpr > 2.0:

            print(
                f"Legitimate FPR "
                f"{legitimate_fpr:.2f}% "
                "is above the 2% target."
            )

        if phishing_recall < 95.0:

            print(
                f"Phishing recall "
                f"{phishing_recall:.2f}% "
                "is below the 95% target."
            )

        if legitimate_errors > 0:

            print(
                f"Legitimate validation errors: "
                f"{legitimate_errors}"
            )

        if phishing_errors > 0:

            print(
                f"Phishing validation errors: "
                f"{phishing_errors}"
            )

    # =========================================================================
    # MODEL INFORMATION
    # =========================================================================

    print()
    print("=" * 78)
    print(
        "MODEL INFORMATION"
    )
    print("=" * 78)
    print()

    print(
        f"Model version         : "
        f"{package.get('model_version', 'V7.4')}"
    )

    print(
        f"Model type            : "
        f"{package.get('model_type', type(model).__name__)}"
    )

    print(
        f"Feature count         : "
        f"{len(feature_names)}"
    )

    print(
        f"Random Forest trees   : "
        f"{getattr(model, 'n_estimators', 'N/A')}"
    )

    print(
        f"Min samples leaf      : "
        f"{getattr(model, 'min_samples_leaf', 'N/A')}"
    )

    print(
        f"Max features          : "
        f"{getattr(model, 'max_features', 'N/A')}"
    )

    print(
        f"RF weight             : "
        f"{package.get('rf_weight', 'N/A')}"
    )

    print(
        f"Malicious threshold   : "
        f"{package.get('malicious_threshold', 'N/A')}"
    )

    print(
        f"Suspicious threshold  : "
        f"{package.get('suspicious_threshold', 'N/A')}"
    )

    print()

    print(
        f"Model path            : "
        f"{MODEL_PATH}"
    )

    # =========================================================================
    # END
    # =========================================================================

    elapsed = (
        time.time()
        - start_time
    )

    print()
    print("=" * 78)
    print(
        "VALIDATION FINISHED"
    )
    print(
        f"Total validation time: "
        f"{elapsed:.2f} seconds"
    )
    print("=" * 78)
    print()

    return (
        0
        if passed
        else 1
    )


# =============================================================================
# ENTRY POINT
# =============================================================================

if __name__ == "__main__":
    sys.exit(
        main()
    )
