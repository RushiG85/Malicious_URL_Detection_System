"""
======================================================================
V7.4 MALICIOUS / PHISHING URL DETECTION MODEL
======================================================================

FINAL TRAINING ARCHITECTURE

V7.4 uses:

    - Existing V6 41-feature extractor
    - Random Forest
    - Domain-aware train/test split
    - Training-only augmentation
    - Real OpenPhish training data
    - Realistic legitimate hard negatives
    - Legitimate authentication URLs
    - Legitimate search/query URLs
    - Legitimate documentation URLs
    - Legitimate long URLs
    - Malicious structural examples
    - Brand impersonation examples
    - IP-based phishing examples
    - Punycode examples
    - @-symbol examples
    - Suspicious TLD examples

IMPORTANT:

The ML model is NOT the final security decision.

The production system should combine:

    ML probability
            +
    deterministic security evidence

This prevents normal legitimate login/documentation URLs
from automatically becoming MALICIOUS merely because they
contain words such as:

    login
    account
    security
    verify
    authentication

TARGET MAPPING:

    0 = Legitimate
    1 = Phishing
======================================================================
"""

import os
import sys
import time
import random
import hashlib
from urllib.parse import (
    urlsplit,
    urlunsplit,
    urlencode,
)

import joblib
import numpy as np
import pandas as pd
import sklearn

from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
    classification_report,
)
from sklearn.model_selection import StratifiedGroupKFold


# =====================================================================
# PROJECT ROOT
# =====================================================================

PROJECT_ROOT = os.path.abspath(
    os.path.join(
        os.path.dirname(__file__),
        "..",
        "..",
    )
)

if PROJECT_ROOT not in sys.path:
    sys.path.insert(
        0,
        PROJECT_ROOT,
    )


# =====================================================================
# FEATURE EXTRACTOR
# =====================================================================

from backend.app.services.url_features_v6 import (
    extract_url_features,
)


# =====================================================================
# PATHS
# =====================================================================

BASE_DATASET_PATH = os.path.join(
    PROJECT_ROOT,
    "ml",
    "dataset",
    "prepared",
    "training_urls_v3.csv",
)

OPENPHISH_PATH = os.path.join(
    PROJECT_ROOT,
    "ml",
    "dataset",
    "real_world",
    "malicious",
    "openphish.txt",
)

TRANCO_PATH = os.path.join(
    PROJECT_ROOT,
    "ml",
    "dataset",
    "real_world",
    "benign",
    "tranco.csv",
)

MODEL_DIR = os.path.join(
    PROJECT_ROOT,
    "ml",
    "saved_models",
)

MODEL_PATH = os.path.join(
    MODEL_DIR,
    "url_model_v7_4.pkl",
)


# =====================================================================
# CONFIGURATION
# =====================================================================

RANDOM_STATE = 42

N_SPLITS = 5

N_ESTIMATORS = 500

MIN_SAMPLES_LEAF = 2

MAX_FEATURES = "sqrt"

N_JOBS = -1

# ML threshold is deliberately kept moderate.
#
# The FINAL malicious decision is handled by the hybrid
# security policy during validation / production.

ML_PHISHING_THRESHOLD = 0.50

ML_SUSPICIOUS_THRESHOLD = 0.35


# =====================================================================
# EXTERNAL DATA LIMITS
# =====================================================================

# OpenPhish data used for model training.
#
# A deterministic holdout is reserved so validation can use
# unseen OpenPhish URLs from the same available feed.

MAX_OPENPHISH_TRAIN = 20_000

OPENPHISH_HOLDOUT_PERCENT = 20


# Tranco data used only as additional legitimate training examples.

MAX_TRANCO_TRAIN = 30_000


# =====================================================================
# HARD EXAMPLE LIMITS
# =====================================================================

MAX_LEGITIMATE_HARD_NEGATIVES = 120_000

MAX_MALICIOUS_HARD_EXAMPLES = 50_000


# =====================================================================
# FEATURE NAMES
# =====================================================================

FEATURE_NAMES = [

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


# =====================================================================
# RANDOM SEED
# =====================================================================

random.seed(
    RANDOM_STATE
)

np.random.seed(
    RANDOM_STATE
)


# =====================================================================
# LEGITIMATE DOMAINS
# =====================================================================

LEGITIMATE_DOMAINS = [

    "google.com",
    "google.co.in",
    "google.co.uk",
    "googleapis.com",
    "googleusercontent.com",
    "googlevideo.com",
    "gstatic.com",

    "microsoft.com",
    "microsoftonline.com",
    "live.com",
    "office.com",
    "office.net",
    "windows.com",
    "windows.net",
    "azure.com",
    "azureedge.net",
    "cloud.microsoft",

    "apple.com",
    "icloud.com",
    "apple-dns.net",
    "aaplimg.com",

    "amazon.com",
    "amazon.in",
    "amazonaws.com",

    "github.com",
    "github.io",
    "githubusercontent.com",
    "gitlab.com",
    "bitbucket.org",

    "stackoverflow.com",
    "stackexchange.com",

    "python.org",
    "pypi.org",
    "docs.python.org",

    "numpy.org",
    "pandas.pydata.org",
    "scikit-learn.org",
    "fastapi.tiangolo.com",

    "mozilla.org",
    "developer.mozilla.org",
    "addons.mozilla.org",
    "support.mozilla.org",

    "wikipedia.org",

    "linkedin.com",
    "facebook.com",
    "instagram.com",
    "youtube.com",
    "youtu.be",

    "reddit.com",
    "twitter.com",
    "x.com",

    "whatsapp.com",
    "whatsapp.net",

    "tiktok.com",

    "netflix.com",
    "spotify.com",

    "dropbox.com",
    "notion.so",
    "canva.com",
    "adobe.com",
    "zoom.us",

    "cloudflare.com",
    "cloudflare.net",
    "cloudflare-dns.com",

    "fastly.net",
    "akamai.net",
    "akam.net",
    "akamaiedge.net",
    "edgekey.net",
    "edgesuite.net",

    "wordpress.org",
    "wordpress.com",

    "samsung.com",
    "roblox.com",

    "pinterest.com",
    "yahoo.com",

    "khanacademy.org",
    "coursera.org",
    "edx.org",
    "mit.edu",
]


# =====================================================================
# LEGITIMATE PATHS
# =====================================================================

LEGITIMATE_PATHS = [

    "/",

    "/login",
    "/signin",
    "/sign-in",

    "/account",
    "/account/",
    "/account/profile",
    "/account/settings",
    "/account/security",

    "/settings",
    "/settings/profile",
    "/settings/security",

    "/search",
    "/search/",
    "/search/results",

    "/help",
    "/help/article",

    "/support",
    "/support/article",

    "/docs",
    "/docs/",
    "/documentation",
    "/documentation/",

    "/en/docs/",
    "/en-us/docs/",
    "/en-US/docs/",

    "/download",
    "/downloads",

    "/products",
    "/products/",

    "/features",
    "/pricing",

    "/blog",
    "/blog/",

    "/news",
    "/news/",

    "/users",
    "/users/",

    "/profile",
    "/profile/",

    "/dashboard",
    "/dashboard/",

    "/oauth",
    "/oauth/authorize",
    "/oauth/callback",

    "/api",
    "/api/docs",
    "/api/v1",

    "/questions",
    "/questions/tagged/python",

    "/explore",
    "/repositories",
    "/topics",

    "/courses",
    "/courses/python",

    "/learn",
    "/learn/python",

    "/watch",
    "/video",
]


# =====================================================================
# LEGITIMATE QUERY PARAMETERS
# =====================================================================

LEGITIMATE_QUERY_VARIANTS = [

    {"q": "python"},

    {"q": "machine learning"},

    {"q": "computer engineering"},

    {"q": "cyber security"},

    {"q": "phishing detection"},

    {"q": "url security"},

    {"query": "python"},

    {"query": "machine learning"},

    {"search": "python"},

    {"search": "security"},

    {"search_query": "python"},

    {"page": "1"},

    {"page": "2"},

    {"page": "10"},

    {"id": "123"},

    {"id": "12345"},

    {"sort": "newest"},

    {"sort": "recent"},

    {"sort": "popular"},

    {"category": "technology"},

    {"category": "science"},

    {"lang": "en"},

    {"type": "article"},

    {"type": "repository"},

    {"tab": "home"},

    {"tab": "repositories"},

    {"view": "all"},

    {"filter": "recent"},

    {"utm_source": "website"},

    {"utm_medium": "referral"},

    {"ref": "homepage"},

    {"returnUrl": "/account"},

    {"next": "/dashboard"},
]


# =====================================================================
# LEGITIMATE FRAGMENTS
# =====================================================================

LEGITIMATE_FRAGMENTS = [

    "results",

    "overview",

    "documentation",

    "installation",

    "examples",

    "configuration",

    "settings",

    "security",

    "profile",

    "features",

    "pricing",

    "download",

    "getting-started",

    "introduction",

    "python",

    "javascript",
]


# =====================================================================
# LEGITIMATE SUBDOMAINS
# =====================================================================

LEGITIMATE_SUBDOMAINS = [

    "www",

    "docs",

    "developer",

    "developers",

    "support",

    "help",

    "accounts",

    "account",

    "login",

    "auth",

    "mail",

    "blog",

    "api",

    "status",

    "community",

    "learn",

    "education",

    "shop",

    "store",

    "news",

    "cdn",

    "static",

    "assets",

    "images",

    "media",

    "console",

    "dashboard",
]


# =====================================================================
# MALICIOUS BRANDS
# =====================================================================

MALICIOUS_BRANDS = [

    "google",

    "microsoft",

    "apple",

    "amazon",

    "paypal",

    "facebook",

    "instagram",

    "linkedin",

    "netflix",

    "spotify",

    "github",

    "outlook",

    "yahoo",

    "whatsapp",

    "telegram",

    "discord",

    "roblox",

    "steam",

    "dropbox",
]


# =====================================================================
# MALICIOUS PATHS
# =====================================================================

MALICIOUS_PATHS = [

    "/login",

    "/signin",

    "/sign-in",

    "/verify",

    "/verification",

    "/account/verify",

    "/account/login",

    "/account/security",

    "/security/verify",

    "/confirm",

    "/confirmation",

    "/password",

    "/password/reset",

    "/recover",

    "/recovery",

    "/authenticate",

    "/authentication",

    "/billing",

    "/payment",

    "/payment/verify",

    "/wallet/verify",

    "/bank/login",

    "/banking/verify",

    "/secure/login",

    "/secure/account",

    "/update/account",

    "/suspended/account",

    "/unlock/account",
]


# =====================================================================
# BASIC URL CLEANING
# =====================================================================

def clean_url(url):

    if pd.isna(url):

        return None

    url = str(
        url
    ).strip()

    if not url:

        return None

    url = url.strip(
        "\"'"
    )

    url = url.replace(
        " ",
        "%20"
    )

    if not (
        url.startswith(
            "http://"
        )
        or
        url.startswith(
            "https://"
        )
        or
        url.startswith(
            "javascript:"
        )
        or
        url.startswith(
            "data:"
        )
    ):

        url = (
            "https://"
            + url
        )

    return url


# =====================================================================
# HOSTNAME
# =====================================================================

def get_hostname(
    url
):

    try:

        parsed = urlsplit(
            url
        )

        hostname = (
            parsed.hostname
        )

        if not hostname:

            return ""

        return (
            hostname
            .lower()
            .rstrip(".")
        )

    except Exception:

        return ""


# =====================================================================
# URL CREATION
# =====================================================================

def make_url(
    domain,
    path="/",
    query=None,
    fragment=None,
    scheme="https",
):

    if not domain:

        return None

    if not path:

        path = "/"

    if not path.startswith(
        "/"
    ):

        path = (
            "/"
            + path
        )

    query_string = ""

    if query:

        query_string = urlencode(
            query,
            doseq=True,
        )

    return urlunsplit(
        (
            scheme,
            domain,
            path,
            query_string,
            fragment or "",
        )
    )


# =====================================================================
# LEGITIMATE URL GENERATION
# =====================================================================

def generate_legitimate_variants(
    domain,
    maximum=250,
):

    variants = set()

    # ---------------------------------------------------------------
    # Homepage
    # ---------------------------------------------------------------

    variants.add(
        make_url(
            domain
        )
    )

    # ---------------------------------------------------------------
    # Normal paths
    # ---------------------------------------------------------------

    for path in LEGITIMATE_PATHS:

        variants.add(
            make_url(
                domain,
                path=path,
            )
        )

    # ---------------------------------------------------------------
    # Path + query
    # ---------------------------------------------------------------

    selected_queries = random.sample(
        LEGITIMATE_QUERY_VARIANTS,
        min(
            12,
            len(
                LEGITIMATE_QUERY_VARIANTS
            )
        ),
    )

    for path in [

        "/search",

        "/search/results",

        "/questions",

        "/repositories",

        "/explore",

        "/products",

        "/blog",

        "/docs",

        "/documentation",

        "/account",

        "/settings",

        "/login",

        "/signin",

        "/dashboard",

    ]:

        for query in selected_queries:

            variants.add(
                make_url(
                    domain,
                    path=path,
                    query=query,
                )
            )

    # ---------------------------------------------------------------
    # Fragments
    # ---------------------------------------------------------------

    for path in [

        "/docs",

        "/documentation",

        "/help",

        "/support",

        "/account",

        "/settings",

        "/features",

        "/pricing",

        "/learn",

        "/blog",

    ]:

        for fragment in random.sample(
            LEGITIMATE_FRAGMENTS,
            min(
                6,
                len(
                    LEGITIMATE_FRAGMENTS
                )
            ),
        ):

            variants.add(
                make_url(
                    domain,
                    path=path,
                    fragment=fragment,
                )
            )

    # ---------------------------------------------------------------
    # Query + fragment
    # ---------------------------------------------------------------

    for _ in range(
        20
    ):

        path = random.choice(
            LEGITIMATE_PATHS
        )

        query = random.choice(
            LEGITIMATE_QUERY_VARIANTS
        )

        fragment = random.choice(
            LEGITIMATE_FRAGMENTS
        )

        variants.add(
            make_url(
                domain,
                path=path,
                query=query,
                fragment=fragment,
            )
        )

    # ---------------------------------------------------------------
    # Legitimate subdomains
    # ---------------------------------------------------------------

    for subdomain in random.sample(
        LEGITIMATE_SUBDOMAINS,
        min(
            10,
            len(
                LEGITIMATE_SUBDOMAINS
            )
        ),
    ):

        host = (
            f"{subdomain}.{domain}"
        )

        variants.add(
            make_url(
                host,
                path=random.choice(
                    LEGITIMATE_PATHS
                ),
            )
        )

    # ---------------------------------------------------------------
    # Long legitimate URLs
    # ---------------------------------------------------------------

    long_paths = [

        (
            "/en-us/documentation/"
            "getting-started/"
            "installation/"
            "configuration/"
            "advanced-settings/"
            "troubleshooting/"
        ),

        (
            "/en-US/docs/Web/"
            "JavaScript/"
            "Guide/"
            "Regular_expressions/"
            "Character_classes/"
        ),

        (
            "/training/modules/"
            "describe-cloud-service-types/"
            "introduction/"
        ),

        (
            "/stable/modules/"
            "ensemble/"
            "random_forest/"
            "classification/"
        ),

        (
            "/questions/tagged/"
            "python/"
            "machine-learning/"
        ),

    ]

    for path in long_paths:

        variants.add(
            make_url(
                domain,
                path=path,
            )
        )

    # ---------------------------------------------------------------
    # Long query
    # ---------------------------------------------------------------

    long_query = {

        "query":
            "machine learning and cybersecurity",

        "category":
            "computer science",

        "language":
            "en",

        "sort":
            "relevance",

        "page":
            "1",

        "source":
            "website",

    }

    variants.add(
        make_url(
            domain,
            path="/search",
            query=long_query,
        )
    )

    return list(
        variants
    )[
        :maximum
    ]


# =====================================================================
# MALICIOUS URL GENERATION
# =====================================================================

def generate_malicious_variants(
    maximum=50_000,
):

    variants = set()

    # ---------------------------------------------------------------
    # Brand impersonation
    # ---------------------------------------------------------------

    suspicious_tlds = [

        ".com",

        ".xyz",

        ".top",

        ".click",

        ".support",

        ".live",

        ".info",

        ".site",

    ]

    for brand in MALICIOUS_BRANDS:

        for suffix in [

            "-login-security",

            "-account-security",

            "-verification",

            "-verify",

            "-secure-login",

            "-security-check",

            "-account-verification",

            "-password-reset",

            "-payment-verification",

            "-support",

        ]:

            for tld in suspicious_tlds:

                domain = (
                    brand
                    + suffix
                    + tld
                )

                for path in random.sample(
                    MALICIOUS_PATHS,
                    min(
                        3,
                        len(
                            MALICIOUS_PATHS
                        )
                    ),
                ):

                    variants.add(
                        make_url(
                            domain,
                            path=path,
                        )
                    )

    # ---------------------------------------------------------------
    # Brand in subdomain
    # ---------------------------------------------------------------

    for brand in MALICIOUS_BRANDS:

        for domain in [

            "evil-example.com",

            "malicious-site.com",

            "account-security.xyz",

            "verify-user.top",

            "secure-check.click",

            "login-service.site",

        ]:

            for subdomain in [

                brand,

                f"{brand}-login",

                f"secure-{brand}",

                f"{brand}-verify",

                f"{brand}-account",

            ]:

                host = (
                    f"{subdomain}.{domain}"
                )

                variants.add(
                    make_url(
                        host,
                        path=random.choice(
                            MALICIOUS_PATHS
                        ),
                    )
                )

    # ---------------------------------------------------------------
    # IP phishing
    # ---------------------------------------------------------------

    ip_addresses = [

        "192.168.1.100",

        "127.0.0.1",

        "185.199.108.153",

        "103.21.244.0",

        "45.33.32.156",

        "172.16.10.20",

        "10.0.0.5",

    ]

    for ip in ip_addresses:

        for path in [

            "/login",

            "/verify",

            "/account/login",

            "/security/verify",

            "/banking/login",

            "/payment/verify",

        ]:

            variants.add(
                make_url(
                    ip,
                    path=path,
                    scheme="http",
                )
            )

    # ---------------------------------------------------------------
    # @ symbol
    # ---------------------------------------------------------------

    for brand in [

        "google.com",

        "microsoft.com",

        "apple.com",

        "paypal.com",

        "amazon.com",

        "linkedin.com",

        "github.com",

        "facebook.com",

    ]:

        for evil_domain in [

            "evil-example.com",

            "malicious-site.xyz",

            "verify-account.top",

            "secure-login.click",

        ]:

            variants.add(
                (
                    "https://"
                    + brand
                    + "@"
                    + evil_domain
                    + "/login"
                )
            )

    # ---------------------------------------------------------------
    # Punycode
    # ---------------------------------------------------------------

    punycode_domains = [

        "xn--pple-43d.com",

        "xn--80ak6aa92e.com",

        "xn--80a2a18a.com",

        "xn--google-login-xyz.com",

    ]

    for domain in punycode_domains:

        variants.add(
            make_url(
                domain,
                path="/login",
            )
        )

        variants.add(
            make_url(
                domain,
                path="/verify",
            )
        )

    # ---------------------------------------------------------------
    # Suspicious TLD
    # ---------------------------------------------------------------

    for brand in [

        "google",

        "microsoft",

        "apple",

        "paypal",

        "amazon",

        "linkedin",

        "netflix",

    ]:

        for tld in [

            ".xyz",

            ".top",

            ".click",

            ".zip",

            ".review",

            ".country",

            ".science",

            ".work",

            ".party",

            ".win",

            ".download",

            ".stream",

            ".loan",

            ".racing",

            ".date",

            ".men",

            ".live",

        ]:

            variants.add(
                make_url(
                    brand
                    + "-login"
                    + tld,
                    path="/verify",
                )
            )

    # ---------------------------------------------------------------
    # Deep subdomains
    # ---------------------------------------------------------------

    suspicious_hosts = [

        "login.verify.account.security.evil-example.com",

        "secure.account.verify.login.evil-example.com",

        "account.security.confirm.login.evil-example.xyz",

        "verify.user.password.security.evil-example.top",

        "paypal.account.verify.evil-example.com",

        "microsoft.login.security.evil-example.com",

        "google.account.confirm.evil-example.top",

    ]

    for host in suspicious_hosts:

        for path in [

            "/",

            "/login",

            "/verify",

            "/account/verify",

        ]:

            variants.add(
                make_url(
                    host,
                    path=path,
                )
            )

    # ---------------------------------------------------------------
    # JavaScript
    # ---------------------------------------------------------------

    variants.add(
        "javascript:alert(document.domain)"
    )

    variants.add(
        "javascript:window.location='http://evil.example/login'"
    )

    variants.add(
        "javascript:document.location='http://evil.example/verify'"
    )

    # ---------------------------------------------------------------
    # Data
    # ---------------------------------------------------------------

    variants.add(
        "data:text/html,<script>alert(1)</script>"
    )

    variants.add(
        "data:text/html,<script>window.location='http://evil.example'</script>"
    )

    # ---------------------------------------------------------------
    # URL shorteners
    # ---------------------------------------------------------------

    for shortener in [

        "tinyurl.com",

        "bit.ly",

        "t.co",

        "is.gd",

        "shorturl.at",

    ]:

        for code in [

            "a8H72k",

            "53w5unnu",

            "Xy72Lm",

            "login123",

            "verify789",

        ]:

            variants.add(
                make_url(
                    shortener,
                    path=f"/{code}",
                )
            )

    # ---------------------------------------------------------------
    # Hosted phishing
    # ---------------------------------------------------------------

    hosted_domains = [

        "account-login.vercel.app",

        "secure-verification.vercel.app",

        "microsoft-login.pages.dev",

        "google-security.pages.dev",

        "paypal-verify.netlify.app",

        "apple-account.replit.app",

        "facebook-verification.github.io",

        "netflix-login.blogspot.com",

        "roblox-security.blogspot.com",

    ]

    for domain in hosted_domains:

        for path in [

            "/",

            "/login",

            "/verify",

            "/account",

            "/security",

        ]:

            variants.add(
                make_url(
                    domain,
                    path=path,
                )
            )

    return list(
        variants
    )[
        :maximum
    ]


# =====================================================================
# LOAD OPENPHISH
# =====================================================================

def load_openphish():

    if not os.path.exists(
        OPENPHISH_PATH
    ):

        print()
        print(
            "OpenPhish file not found."
        )

        return []

    urls = []

    try:

        with open(
            OPENPHISH_PATH,
            "r",
            encoding="utf-8",
            errors="ignore",
        ) as file:

            for line in file:

                url = (
                    line.strip()
                )

                if not url:

                    continue

                if (
                    url.startswith(
                        "http://"
                    )
                    or
                    url.startswith(
                        "https://"
                    )
                ):

                    url = clean_url(
                        url
                    )

                    if url:

                        urls.append(
                            url
                        )

    except Exception as exc:

        print(
            f"OpenPhish loading error: "
            f"{exc}"
        )

        return []

    urls = list(
        dict.fromkeys(
            urls
        )
    )

    print()
    print(
        f"OpenPhish URLs available: "
        f"{len(urls):,}"
    )

    return urls


# =====================================================================
# LOAD TRANCO
# =====================================================================

def load_tranco(
    limit=30_000
):

    if not os.path.exists(
        TRANCO_PATH
    ):

        print()
        print(
            "Tranco file not found."
        )

        return []

    domains = []

    try:

        with open(
            TRANCO_PATH,
            "r",
            encoding="utf-8",
            errors="ignore",
        ) as file:

            for line in file:

                line = line.strip()

                if not line:

                    continue

                parts = line.split(
                    ","
                )

                if len(parts) >= 2:

                    domain = (
                        parts[-1]
                        .strip()
                        .strip("\"'")
                    )

                else:

                    domain = (
                        parts[0]
                        .strip()
                        .strip("\"'")
                    )

                if domain.lower() in {
                    "domain",
                    "url",
                }:

                    continue

                if domain:

                    domains.append(
                        domain
                    )

                if len(domains) >= limit:

                    break

    except Exception as exc:

        print(
            f"Tranco loading error: "
            f"{exc}"
        )

        return []

    domains = list(
        dict.fromkeys(
            domains
        )
    )

    print()
    print(
        f"Tranco domains loaded: "
        f"{len(domains):,}"
    )

    return domains


# =====================================================================
# DETERMINISTIC OPENPHISH HOLDOUT
# =====================================================================

def split_openphish(
    urls
):
    """
    Deterministically reserve 20% of OpenPhish URLs.

    The holdout is NOT used for model training.

    This allows the validation script to reproduce the
    same unseen OpenPhish subset.
    """

    training = []

    holdout = []

    for url in urls:

        digest = hashlib.sha256(
            url.lower()
            .strip()
            .encode(
                "utf-8"
            )
        ).hexdigest()

        bucket = (
            int(
                digest[:8],
                16,
            )
            % 100
        )

        if bucket < OPENPHISH_HOLDOUT_PERCENT:

            holdout.append(
                url
            )

        else:

            training.append(
                url
            )

    return (
        training,
        holdout,
    )


# =====================================================================
# LOAD BASE DATASET
# =====================================================================

def load_base_dataset():

    if not os.path.exists(
        BASE_DATASET_PATH
    ):

        raise FileNotFoundError(
            f"\nTraining dataset not found:\n"
            f"{BASE_DATASET_PATH}"
        )

    df = pd.read_csv(
        BASE_DATASET_PATH,
        usecols=[
            "url",
            "label",
        ],
    )

    print()
    print(
        f"Original dataset rows: "
        f"{len(df):,}"
    )

    df["url"] = (
        df["url"]
        .map(
            clean_url
        )
    )

    df["label"] = pd.to_numeric(
        df["label"],
        errors="coerce",
    )

    df = df[
        df["url"].notna()
        & df["label"].isin(
            [0, 1]
        )
    ].copy()

    df["label"] = (
        df["label"]
        .astype(
            np.int8
        )
    )

    # ---------------------------------------------------------------
    # URL normalization
    # ---------------------------------------------------------------

    df["url_key"] = (
        df["url"]
        .str.lower()
        .str.strip()
    )

    # ---------------------------------------------------------------
    # Remove conflicting URL labels
    # ---------------------------------------------------------------

    conflict_counts = (
        df.groupby(
            "url_key"
        )["label"]
        .nunique()
    )

    conflicts = set(
        conflict_counts[
            conflict_counts > 1
        ].index
    )

    if conflicts:

        print(
            f"Conflicting URLs removed: "
            f"{len(conflicts):,}"
        )

        df = df[
            ~df["url_key"].isin(
                conflicts
            )
        ].copy()

    # ---------------------------------------------------------------
    # Deduplicate
    # ---------------------------------------------------------------

    df = (
        df.drop_duplicates(
            subset=[
                "url_key"
            ]
        )
        .drop(
            columns=[
                "url_key"
            ]
        )
        .reset_index(
            drop=True
        )
    )

    print()
    print(
        "Cleaned base dataset:"
    )

    print(
        f"  Rows       : "
        f"{len(df):,}"
    )

    print(
        f"  Legitimate : "
        f"{(df['label'] == 0).sum():,}"
    )

    print(
        f"  Phishing   : "
        f"{(df['label'] == 1).sum():,}"
    )

    return df


# =====================================================================
# ADD EXTERNAL TRAINING DATA
# =====================================================================

def add_external_training_data(
    df
):
    """
    Add OpenPhish training data and Tranco legitimate data.

    OpenPhish holdout is excluded.
    """

    openphish_urls = (
        load_openphish()
    )

    openphish_train, openphish_holdout = (
        split_openphish(
            openphish_urls
        )
    )

    openphish_train = openphish_train[
        :MAX_OPENPHISH_TRAIN
    ]

    print()
    print(
        f"OpenPhish training URLs: "
        f"{len(openphish_train):,}"
    )

    print(
        f"OpenPhish holdout URLs: "
        f"{len(openphish_holdout):,}"
    )

    openphish_df = pd.DataFrame(
        {
            "url": openphish_train,
            "label": 1,
        }
    )

    # ---------------------------------------------------------------
    # Tranco
    # ---------------------------------------------------------------

    tranco_domains = load_tranco(
        limit=MAX_TRANCO_TRAIN
    )

    tranco_urls = []

    for domain in tranco_domains:

        cleaned_domain = (
            domain
            .replace(
                "https://",
                ""
            )
            .replace(
                "http://",
                ""
            )
            .strip(
                "/"
            )
        )

        if not cleaned_domain:

            continue

        tranco_urls.append(
            "https://"
            + cleaned_domain
        )

    tranco_df = pd.DataFrame(
        {
            "url": tranco_urls,
            "label": 0,
        }
    )

    print()
    print(
        f"Tranco training URLs: "
        f"{len(tranco_df):,}"
    )

    # ---------------------------------------------------------------
    # Combine
    # ---------------------------------------------------------------

    combined = pd.concat(
        [
            df[
                [
                    "url",
                    "label",
                ]
            ],
            openphish_df,
            tranco_df,
        ],
        ignore_index=True,
    )

    combined["url"] = (
        combined["url"]
        .map(
            clean_url
        )
    )

    combined = combined[
        combined["url"].notna()
    ].copy()

    combined["url_key"] = (
        combined["url"]
        .str.lower()
        .str.strip()
    )

    # ---------------------------------------------------------------
    # Remove conflicts
    # ---------------------------------------------------------------

    label_counts = (
        combined.groupby(
            "url_key"
        )["label"]
        .nunique()
    )

    conflicts = set(
        label_counts[
            label_counts > 1
        ].index
    )

    if conflicts:

        print(
            f"External-data conflicts removed: "
            f"{len(conflicts):,}"
        )

        combined = combined[
            ~combined["url_key"].isin(
                conflicts
            )
        ].copy()

    # ---------------------------------------------------------------
    # Deduplicate
    # ---------------------------------------------------------------

    combined = (
        combined.drop_duplicates(
            subset=[
                "url_key"
            ]
        )
        .drop(
            columns=[
                "url_key"
            ]
        )
        .reset_index(
            drop=True
        )
    )

    print()
    print(
        "Dataset after external data:"
    )

    print(
        f"  Rows       : "
        f"{len(combined):,}"
    )

    print(
        f"  Legitimate : "
        f"{(combined['label'] == 0).sum():,}"
    )

    print(
        f"  Phishing   : "
        f"{(combined['label'] == 1).sum():,}"
    )

    return (
        combined,
        openphish_holdout,
    )


# =====================================================================
# DOMAIN-AWARE SPLIT
# =====================================================================

def domain_aware_split(
    df
):

    working = df.copy()

    working["hostname"] = (
        working["url"]
        .map(
            get_hostname
        )
    )

    working = working[
        working["hostname"] != ""
    ].copy()

    print()
    print(
        f"Rows with valid hostname: "
        f"{len(working):,}"
    )

    both_label_hosts = (
        working.groupby(
            "hostname"
        )["label"]
        .nunique()
    )

    both_label_hosts = (
        both_label_hosts[
            both_label_hosts > 1
        ]
    )

    print(
        f"Hostnames containing both labels: "
        f"{len(both_label_hosts):,}"
    )

    X_dummy = np.zeros(
        (
            len(working),
            1,
        ),
        dtype=np.float32,
    )

    y = working[
        "label"
    ].to_numpy()

    groups = working[
        "hostname"
    ].to_numpy()

    splitter = (
        StratifiedGroupKFold(
            n_splits=N_SPLITS,
            shuffle=True,
            random_state=RANDOM_STATE,
        )
    )

    overall_ratio = y.mean()

    best_split = None

    best_difference = float(
        "inf"
    )

    for fold_number, (
        train_idx,
        test_idx,
    ) in enumerate(
        splitter.split(
            X_dummy,
            y,
            groups,
        ),
        start=1,
    ):

        test_ratio = (
            y[test_idx].mean()
        )

        difference = abs(
            test_ratio
            - overall_ratio
        )

        print(
            f"Fold {fold_number}: "
            f"test rows="
            f"{len(test_idx):,}, "
            f"phishing ratio="
            f"{test_ratio * 100:.2f}%"
        )

        if difference < best_difference:

            best_difference = (
                difference
            )

            best_split = (
                train_idx,
                test_idx,
            )

    train_idx, test_idx = (
        best_split
    )

    train_df = (
        working.iloc[
            train_idx
        ]
        .copy()
        .reset_index(
            drop=True
        )
    )

    test_df = (
        working.iloc[
            test_idx
        ]
        .copy()
        .reset_index(
            drop=True
        )
    )

    train_hosts = set(
        train_df[
            "hostname"
        ]
    )

    test_hosts = set(
        test_df[
            "hostname"
        ]
    )

    overlap = (
        train_hosts
        & test_hosts
    )

    print()
    print(
        f"Train rows: "
        f"{len(train_df):,}"
    )

    print(
        f"Test rows : "
        f"{len(test_df):,}"
    )

    print(
        f"Train unique hostnames: "
        f"{len(train_hosts):,}"
    )

    print(
        f"Test unique hostnames : "
        f"{len(test_hosts):,}"
    )

    print(
        f"Hostname overlap: "
        f"{len(overlap)}"
    )

    if overlap:

        raise RuntimeError(
            "CRITICAL: hostname leakage detected."
        )

    print()
    print(
        "Hostname leakage check: PASSED"
    )

    return (
        train_df,
        test_df,
    )


# =====================================================================
# ADD LEGITIMATE HARD NEGATIVES
# =====================================================================

def add_legitimate_hard_negatives(
    train_df
):

    generated = set()

    # ---------------------------------------------------------------
    # Built-in legitimate domains
    # ---------------------------------------------------------------

    domains = list(
        LEGITIMATE_DOMAINS
    )

    # ---------------------------------------------------------------
    # Domains from training data
    # ---------------------------------------------------------------

    training_legit_urls = (
        train_df[
            train_df["label"] == 0
        ]["url"]
        .tolist()
    )

    selected = random.sample(
        training_legit_urls,
        min(
            25_000,
            len(
                training_legit_urls
            )
        ),
    )

    for url in selected:

        hostname = get_hostname(
            url
        )

        if hostname:

            domains.append(
                hostname
            )

    domains = list(
        dict.fromkeys(
            domains
        )
    )

    # ---------------------------------------------------------------
    # Generate
    # ---------------------------------------------------------------

    for domain in domains:

        generated.update(
            generate_legitimate_variants(
                domain,
                maximum=400,
            )
        )

        if len(generated) >= (
            MAX_LEGITIMATE_HARD_NEGATIVES
        ):

            break

    generated = list(
        dict.fromkeys(
            generated
        )
    )

    random.Random(
        RANDOM_STATE
    ).shuffle(
        generated
    )

    generated = generated[
        :MAX_LEGITIMATE_HARD_NEGATIVES
    ]

    hard_df = pd.DataFrame(
        {
            "url": generated,
            "label": 0,
        }
    )

    print()
    print(
        f"Generated legitimate hard negatives: "
        f"{len(hard_df):,}"
    )

    return hard_df


# =====================================================================
# ADD MALICIOUS HARD EXAMPLES
# =====================================================================

def add_malicious_hard_examples(
    train_df
):

    generated = set()

    # ---------------------------------------------------------------
    # Structural examples
    # ---------------------------------------------------------------

    generated.update(
        generate_malicious_variants(
            maximum=MAX_MALICIOUS_HARD_EXAMPLES
        )
    )

    # ---------------------------------------------------------------
    # Existing malicious hosts
    # ---------------------------------------------------------------

    malicious_urls = (
        train_df[
            train_df["label"] == 1
        ]["url"]
        .tolist()
    )

    selected = random.sample(
        malicious_urls,
        min(
            40_000,
            len(
                malicious_urls
            )
        ),
    )

    for url in selected:

        try:

            parsed = urlsplit(
                url
            )

            hostname = (
                parsed.hostname
            )

            if not hostname:

                continue

            scheme = (
                parsed.scheme
                or "https"
            )

            # -------------------------------------------------------
            # Malicious paths
            # -------------------------------------------------------

            for path in random.sample(
                MALICIOUS_PATHS,
                min(
                    4,
                    len(
                        MALICIOUS_PATHS
                    )
                ),
            ):

                generated.add(
                    make_url(
                        hostname,
                        path=path,
                        scheme=scheme,
                    )
                )

            # -------------------------------------------------------
            # Suspicious query variants
            # -------------------------------------------------------

            queries = [

                {"verify": "true"},

                {"account": "verify"},

                {"session": "expired"},

                {"security": "check"},

                {"password": "reset"},

                {"payment": "required"},

                {"redirect": "login"},

            ]

            for query in random.sample(
                queries,
                min(
                    3,
                    len(
                        queries
                    )
                ),
            ):

                generated.add(
                    make_url(
                        hostname,
                        path="/login",
                        query=query,
                        scheme=scheme,
                    )
                )

        except Exception:

            continue

        if len(generated) >= (
            MAX_MALICIOUS_HARD_EXAMPLES
        ):

            break

    generated = list(
        dict.fromkeys(
            generated
        )
    )

    random.Random(
        RANDOM_STATE
    ).shuffle(
        generated
    )

    generated = generated[
        :MAX_MALICIOUS_HARD_EXAMPLES
    ]

    hard_df = pd.DataFrame(
        {
            "url": generated,
            "label": 1,
        }
    )

    print()
    print(
        f"Generated malicious hard examples: "
        f"{len(hard_df):,}"
    )

    return hard_df


# =====================================================================
# PREPARE TRAINING DATA
# =====================================================================

def prepare_training_data(
    train_df
):

    legitimate_hard = (
        add_legitimate_hard_negatives(
            train_df
        )
    )

    malicious_hard = (
        add_malicious_hard_examples(
            train_df
        )
    )

    base = train_df[
        [
            "url",
            "label",
        ]
    ].copy()

    combined = pd.concat(
        [
            base,
            legitimate_hard,
            malicious_hard,
        ],
        ignore_index=True,
    )

    combined["url"] = (
        combined["url"]
        .map(
            clean_url
        )
    )

    combined = combined[
        combined["url"].notna()
    ].copy()

    combined["url_key"] = (
        combined["url"]
        .str.lower()
        .str.strip()
    )

    # ---------------------------------------------------------------
    # Remove conflicts
    # ---------------------------------------------------------------

    label_counts = (
        combined.groupby(
            "url_key"
        )["label"]
        .nunique()
    )

    conflicts = set(
        label_counts[
            label_counts > 1
        ].index
    )

    if conflicts:

        print()
        print(
            f"Training conflicts removed: "
            f"{len(conflicts):,}"
        )

        combined = combined[
            ~combined["url_key"].isin(
                conflicts
            )
        ].copy()

    # ---------------------------------------------------------------
    # Deduplicate
    # ---------------------------------------------------------------

    combined = (
        combined.drop_duplicates(
            subset=[
                "url_key"
            ]
        )
        .drop(
            columns=[
                "url_key"
            ]
        )
        .reset_index(
            drop=True
        )
    )

    # ---------------------------------------------------------------
    # Shuffle
    # ---------------------------------------------------------------

    combined = (
        combined.sample(
            frac=1.0,
            random_state=RANDOM_STATE,
        )
        .reset_index(
            drop=True
        )
    )

    print()
    print(
        "FINAL TRAINING DATA"
    )

    print(
        f"Rows       : "
        f"{len(combined):,}"
    )

    print(
        f"Legitimate : "
        f"{(combined['label'] == 0).sum():,}"
    )

    print(
        f"Phishing   : "
        f"{(combined['label'] == 1).sum():,}"
    )

    return combined


# =====================================================================
# FEATURE EXTRACTION
# =====================================================================

def extract_features(
    urls
):

    rows = []

    errors = []

    total = len(
        urls
    )

    start = time.time()

    for index, url in enumerate(
        urls,
        start=1,
    ):

        try:

            result = (
                extract_url_features(
                    url
                )
            )

            row = []

            for feature in FEATURE_NAMES:

                value = result.get(
                    feature,
                    0.0,
                )

                try:

                    value = float(
                        value
                    )

                except Exception:

                    value = 0.0

                row.append(
                    value
                )

            rows.append(
                row
            )

        except Exception as exc:

            errors.append(
                (
                    url,
                    str(exc),
                )
            )

            rows.append(
                [
                    0.0
                    for _ in FEATURE_NAMES
                ]
            )

        if (
            index % 25_000 == 0
            or index == total
        ):

            elapsed = (
                time.time()
                - start
            )

            print(
                f"Processed "
                f"{index:,}/{total:,} "
                f"({index / total * 100:.1f}%) "
                f"| Errors: "
                f"{len(errors):,} "
                f"| Time: "
                f"{elapsed:.1f}s"
            )

    matrix = np.asarray(
        rows,
        dtype=np.float32,
    )

    return (
        matrix,
        errors,
    )


# =====================================================================
# TRAIN RANDOM FOREST
# =====================================================================

def train_model(
    X_train,
    y_train,
):

    print()
    print(
        "=" * 78
    )

    print(
        "RANDOM FOREST TRAINING"
    )

    print(
        "=" * 78
    )

    print()
    print(
        f"Estimators       : "
        f"{N_ESTIMATORS}"
    )

    print(
        f"Min samples leaf : "
        f"{MIN_SAMPLES_LEAF}"
    )

    print(
        f"Max features     : "
        f"{MAX_FEATURES}"
    )

    print(
        f"Jobs             : "
        f"{N_JOBS}"
    )

    print(
        "Class weighting   : balanced_subsample"
    )

    start = time.time()

    model = RandomForestClassifier(

        n_estimators=N_ESTIMATORS,

        min_samples_leaf=MIN_SAMPLES_LEAF,

        max_features=MAX_FEATURES,

        class_weight="balanced_subsample",

        random_state=RANDOM_STATE,

        n_jobs=N_JOBS,

    )

    model.fit(
        X_train,
        y_train,
    )

    elapsed = (
        time.time()
        - start
    )

    print()
    print(
        f"Training time: "
        f"{elapsed:.2f} seconds"
    )

    return model


# =====================================================================
# EVALUATION
# =====================================================================

def evaluate_model(
    model,
    X_test,
    y_test,
):

    probabilities = (
        model.predict_proba(
            X_test
        )[:, 1]
    )

    predictions = (
        probabilities
        >= ML_PHISHING_THRESHOLD
    ).astype(
        np.int8
    )

    accuracy = (
        accuracy_score(
            y_test,
            predictions,
        )
        * 100
    )

    precision = (
        precision_score(
            y_test,
            predictions,
            zero_division=0,
        )
        * 100
    )

    recall = (
        recall_score(
            y_test,
            predictions,
            zero_division=0,
        )
        * 100
    )

    f1 = (
        f1_score(
            y_test,
            predictions,
            zero_division=0,
        )
        * 100
    )

    cm = confusion_matrix(
        y_test,
        predictions,
    )

    tn, fp, fn, tp = (
        cm.ravel()
    )

    legitimate_total = (
        tn + fp
    )

    phishing_total = (
        fn + tp
    )

    legitimate_fpr = (
        fp
        / legitimate_total
        * 100
        if legitimate_total
        else 0.0
    )

    phishing_recall = (
        tp
        / phishing_total
        * 100
        if phishing_total
        else 0.0
    )

    print()
    print(
        "=" * 78
    )

    print(
        "V7.4 DOMAIN-AWARE TEST RESULTS"
    )

    print(
        "=" * 78
    )

    print()
    print(
        f"Accuracy       : "
        f"{accuracy:.2f}%"
    )

    print(
        f"Precision      : "
        f"{precision:.2f}%"
    )

    print(
        f"Recall         : "
        f"{recall:.2f}%"
    )

    print(
        f"F1 Score       : "
        f"{f1:.2f}%"
    )

    print(
        f"Legitimate FPR : "
        f"{legitimate_fpr:.4f}%"
    )

    print(
        f"Phish Recall   : "
        f"{phishing_recall:.2f}%"
    )

    print()
    print(
        "Confusion Matrix:"
    )

    print(
        cm
    )

    print()
    print(
        classification_report(
            y_test,
            predictions,
            target_names=[
                "Legitimate",
                "Phishing",
            ],
            digits=4,
            zero_division=0,
        )
    )

    return {
        "accuracy": accuracy,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "legitimate_fpr": legitimate_fpr,
        "phishing_recall": phishing_recall,
        "confusion_matrix": cm.tolist(),
    }


# =====================================================================
# FEATURE IMPORTANCE
# =====================================================================

def print_feature_importance(
    model
):

    print()
    print(
        "=" * 78
    )

    print(
        "FEATURE IMPORTANCE"
    )

    print(
        "=" * 78
    )

    importance = pd.DataFrame(
        {
            "feature": FEATURE_NAMES,

            "importance":
                model.feature_importances_,
        }
    )

    importance = (
        importance.sort_values(
            "importance",
            ascending=False,
        )
    )

    for _, row in (
        importance.iterrows()
    ):

        print(
            f"{row['feature']:<40} "
            f"{row['importance']:.6f}"
        )

    return importance


# =====================================================================
# SAVE MODEL
# =====================================================================

def save_model(
    model,
    metrics,
    openphish_holdout_count,
):

    os.makedirs(
        MODEL_DIR,
        exist_ok=True,
    )

    package = {

        "model_version":
            "V7.4",

        "model_type":
            "RandomForestClassifier",

        # Stored so the production predictor can detect sklearn version drift
        # (WARN-003 fix) and warn ops teams before silent regressions appear.
        "sklearn_version":
            sklearn.__version__,

        "rf_model":
            model,

        "feature_names":
            FEATURE_NAMES,

        # Top-level feature_count for quick access by the predictor loader.
        "feature_count":
            len(FEATURE_NAMES),

        "target_mapping":
            {
                0: "LEGITIMATE",
                1: "PHISHING",
            },

        "rf_weight":
            1.0,

        "char_weight":
            0.0,

        "word_weight":
            0.0,

        "malicious_threshold":
            ML_PHISHING_THRESHOLD,

        "suspicious_threshold":
            ML_SUSPICIOUS_THRESHOLD,

        "metrics":
            metrics,

        "external_data":
            {
                "openphish_training":
                    True,

                "openphish_holdout":
                    True,

                "openphish_holdout_count":
                    openphish_holdout_count,

                "tranco_training":
                    True,
            },

        "design":
            {

                "feature_count":
                    42,

                "character_tfidf":
                    False,

                "word_tfidf":
                    False,

                "calibration":
                    False,

                "domain_aware_split":
                    True,

                "training_only_augmentation":
                    True,

                "legitimate_hard_negatives":
                    True,

                "malicious_hard_examples":
                    True,

                "query_parameters_preserved":
                    True,

                "fragments_preserved":
                    True,

                "hybrid_security_policy":
                    True,

            },

    }

    joblib.dump(
        package,
        MODEL_PATH,
        compress=3,
    )

    print()
    print(
        "=" * 78
    )

    print(
        "MODEL SAVED SUCCESSFULLY"
    )

    print(
        "=" * 78
    )

    print()
    print(
        MODEL_PATH
    )


# =====================================================================
# MAIN
# =====================================================================

def main():

    total_start = time.time()

    print()
    print(
        "=" * 78
    )

    print(
        "V7.4 FINAL MALICIOUS URL DETECTION MODEL"
    )

    print(
        "=" * 78
    )

    print()
    print(
        "Architecture:"
    )

    print(
        "  Random Forest + deterministic security policy"
    )

    print(
        "  42 existing V6 features"
    )

    print(
        "  Domain-aware split"
    )

    print(
        "  OpenPhish training data"
    )

    print(
        "  OpenPhish holdout"
    )

    print(
        "  Tranco legitimate data"
    )

    print(
        "  Legitimate hard negatives"
    )

    print(
        "  Malicious hard examples"
    )

    print()
    print(
        "Target mapping:"
    )

    print(
        "  0 -> Legitimate"
    )

    print(
        "  1 -> Phishing"
    )

    print()
    print(
        f"Output:"
    )

    print(
        MODEL_PATH
    )

    # ================================================================
    # 1. LOAD BASE
    # ================================================================

    print()
    print(
        "=" * 78
    )

    print(
        "[1/8] LOAD BASE DATASET"
    )

    print(
        "=" * 78
    )

    base_df = load_base_dataset()

    # ================================================================
    # 2. EXTERNAL DATA
    # ================================================================

    print()
    print(
        "=" * 78
    )

    print(
        "[2/8] ADD REAL-WORLD DATA"
    )

    print(
        "=" * 78
    )

    combined_df, openphish_holdout = (
        add_external_training_data(
            base_df
        )
    )

    # ================================================================
    # 3. DOMAIN SPLIT
    # ================================================================

    print()
    print(
        "=" * 78
    )

    print(
        "[3/8] DOMAIN-AWARE SPLIT"
    )

    print(
        "=" * 78
    )

    train_df, test_df = (
        domain_aware_split(
            combined_df
        )
    )

    # ================================================================
    # 4. TRAIN AUGMENTATION
    # ================================================================

    print()
    print(
        "=" * 78
    )

    print(
        "[4/8] TRAINING-ONLY AUGMENTATION"
    )

    print(
        "=" * 78
    )

    print()
    print(
        "Test dataset will remain untouched."
    )

    train_augmented = (
        prepare_training_data(
            train_df
        )
    )

    # ================================================================
    # 5. TRAIN FEATURES
    # ================================================================

    print()
    print(
        "=" * 78
    )

    print(
        "[5/8] TRAINING FEATURES"
    )

    print(
        "=" * 78
    )

    train_urls = (
        train_augmented[
            "url"
        ].tolist()
    )

    y_train = (
        train_augmented[
            "label"
        ]
        .to_numpy(
            dtype=np.int8
        )
    )

    X_train, train_errors = (
        extract_features(
            train_urls
        )
    )

    print()
    print(
        f"Training matrix: "
        f"{X_train.shape}"
    )

    print(
        f"Training feature errors: "
        f"{len(train_errors):,}"
    )

    if train_errors:

        print()
        print(
            "First errors:"
        )

        for url, error in (
            train_errors[:10]
        ):

            print(
                url
            )

            print(
                error
            )

    # ================================================================
    # 6. TEST FEATURES
    # ================================================================

    print()
    print(
        "=" * 78
    )

    print(
        "[6/8] TEST FEATURES"
    )

    print(
        "=" * 78
    )

    test_urls = (
        test_df[
            "url"
        ].tolist()
    )

    y_test = (
        test_df[
            "label"
        ]
        .to_numpy(
            dtype=np.int8
        )
    )

    X_test, test_errors = (
        extract_features(
            test_urls
        )
    )

    print()
    print(
        f"Testing matrix: "
        f"{X_test.shape}"
    )

    print(
        f"Testing feature errors: "
        f"{len(test_errors):,}"
    )

    if test_errors:

        print()
        print(
            "First errors:"
        )

        for url, error in (
            test_errors[:10]
        ):

            print(
                url
            )

            print(
                error
            )

    # ================================================================
    # 7. TRAIN
    # ================================================================

    print()
    print(
        "=" * 78
    )

    print(
        "[7/8] TRAIN MODEL"
    )

    print(
        "=" * 78
    )

    model = train_model(
        X_train,
        y_train,
    )

    # ================================================================
    # 8. EVALUATE
    # ================================================================

    print()
    print(
        "=" * 78
    )

    print(
        "[8/8] EVALUATE MODEL"
    )

    print(
        "=" * 78
    )

    metrics = evaluate_model(
        model,
        X_test,
        y_test,
    )

    # ================================================================
    # FEATURE IMPORTANCE
    # ================================================================

    print_feature_importance(
        model
    )

    # ================================================================
    # SAVE
    # ================================================================

    save_model(
        model,
        metrics,
        len(
            openphish_holdout
        ),
    )

    # ================================================================
    # FINAL
    # ================================================================

    elapsed = (
        time.time()
        - total_start
    )

    print()
    print(
        "=" * 78
    )

    print(
        "V7.4 TRAINING COMPLETED"
    )

    print(
        "=" * 78
    )

    print()
    print(
        f"Total time: "
        f"{elapsed:.2f} seconds"
    )

    print()
    print(
        "Model:"
    )

    print(
        MODEL_PATH
    )

    print()
    print(
        "Next step:"
    )

    print(
        "python ml/training/validate_model_v7_4.py"
    )

    print()


# =====================================================================
# ENTRY POINT
# =====================================================================

if __name__ == "__main__":
    main()