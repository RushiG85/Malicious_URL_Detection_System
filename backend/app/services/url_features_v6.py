import ipaddress
import math
import re
from collections import Counter
from urllib.parse import unquote, urlparse


def _shannon_entropy(text: str) -> float:
    """Return the Shannon entropy (bits) of a string. Returns 0.0 for empty input."""
    if not text:
        return 0.0
    counter = Counter(text)
    n = len(text)
    return -sum((v / n) * math.log2(v / n) for v in counter.values())


# ============================================================
# SUSPICIOUS KEYWORDS
# ============================================================

SUSPICIOUS_KEYWORDS = [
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
]


# ============================================================
# SUSPICIOUS TLDs
# ============================================================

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


# ============================================================
# COMMON BRANDS
# ============================================================

BRANDS = [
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
]


# ============================================================
# ENTROPY
# ============================================================

def calculate_entropy(value: str) -> float:

    if not value:
        return 0.0

    counter = Counter(value)

    length = len(value)

    entropy = 0.0

    for count in counter.values():

        probability = count / length

        entropy -= (
            probability
            * math.log2(probability)
        )

    return entropy


# ============================================================
# IP ADDRESS
# ============================================================

def is_ip_address(hostname: str) -> int:
    """Detect IPv4, IPv6, decimal-integer and hex-encoded IP addresses."""
    if not hostname:
        return 0

    host = hostname.strip().strip("[]").split("%", 1)[0]

    # Standard IPv4 and IPv6 via the stdlib
    try:
        ipaddress.ip_address(host)
        return 1
    except ValueError:
        pass

    # Single 32-bit decimal integer IPv4 (e.g. 2130706433 == 127.0.0.1)
    if host.isdecimal():
        try:
            value = int(host, 10)
            if 0 <= value <= 0xFFFFFFFF:
                ipaddress.IPv4Address(value)
                return 1
        except (ValueError, ipaddress.AddressValueError):
            pass

    # Dotted hexadecimal IPv4 (e.g. 0x7f.0x0.0x0.0x1)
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
                ipaddress.IPv4Address(".".join(str(v) for v in values))
                return 1
            except ipaddress.AddressValueError:
                pass

    return 0


# ============================================================
# HOSTNAME CLEANING
# ============================================================

def clean_hostname(hostname: str) -> str:

    hostname = hostname.lower().strip()

    if hostname.startswith("www."):

        hostname = hostname[4:]

    return hostname


# ============================================================
# SUBDOMAIN COUNT
# ============================================================

def count_subdomains(hostname: str) -> int:

    if not hostname:
        return 0

    parts = hostname.split(".")

    if len(parts) <= 2:
        return 0

    return len(parts) - 2


# ============================================================
# KEYWORD COUNT
# ============================================================

def count_keyword_matches(
    text: str,
    keywords,
) -> int:

    if not text:
        return 0

    text = text.lower()

    count = 0

    for keyword in keywords:

        if keyword in text:

            count += 1

    return count


# ============================================================
# REPEATED CHARACTERS
# ============================================================

def count_repeated_characters(
    value: str,
) -> int:

    if not value:
        return 0

    count = 0

    for index in range(
        1,
        len(value),
    ):

        if (
            value[index]
            == value[index - 1]
        ):

            count += 1

    return count


# ============================================================
# MAX LABEL LENGTH
# ============================================================

def max_hostname_label_length(
    hostname: str,
) -> int:

    if not hostname:
        return 0

    labels = hostname.split(".")

    if not labels:
        return 0

    return max(
        len(label)
        for label in labels
    )


# ============================================================
# REGISTERED DOMAIN
# ============================================================

def get_registered_domain(
    hostname: str,
) -> str:
    """Return a registrable domain using common multi-label public suffixes.

    This helper is used for security-rule decisions only. The trained 41-feature
    vector and its feature order are intentionally left unchanged.
    """
    hostname = (hostname or "").strip().lower().strip(".")
    if not hostname:
        return ""

    # IP addresses and single-label hosts have no registrable domain.
    if is_ip_address(hostname) or "." not in hostname:
        return hostname

    parts = hostname.split(".")
    multi_label_suffixes = {
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "co.in", "firm.in", "net.in", "org.in", "gen.in", "ind.in",
        "com.au", "net.au", "org.au", "edu.au", "co.nz", "org.nz",
        "com.br", "com.cn", "com.sg", "co.jp", "co.za", "com.mx",
        "com.tr", "com.tw", "com.hk", "com.my", "com.ph",
    }
    suffix2 = ".".join(parts[-2:])
    if suffix2 in multi_label_suffixes and len(parts) >= 3:
        return ".".join(parts[-3:])

    return ".".join(parts[-2:])


# ============================================================
# BRAND IMPERSONATION
# ============================================================

def detect_brand_impersonation(
    hostname: str,
) -> int:
    """Flag brand tokens placed outside the actual registrable domain.

    A brand appearing in a path/query is not considered here; only hostname
    labels are examined. Legitimate multi-part domains such as google.co.in
    and amazon.co.uk are handled by get_registered_domain().
    """
    hostname = (hostname or "").strip().lower().strip(".")
    if not hostname:
        return 0

    registered_domain = get_registered_domain(hostname)
    host_labels = set(hostname.split("."))
    registered_labels = set(registered_domain.split("."))

    for brand in BRANDS:
        if brand not in hostname:
            continue

        # The brand is a label of the registrable domain itself (e.g.
        # google.co.in), so it is not a subdomain-level impersonation.
        if brand in registered_labels:
            # Still catch deceptive registered names such as amazon-login.com.
            if re.search(r"(?:^|[.-])" + re.escape(brand) + r"(?:[-.]|$)", registered_domain):
                if any(keyword in registered_domain for keyword in SUSPICIOUS_KEYWORDS):
                    return 1
            continue

        # A brand in a subdomain/prefix while the registrable domain belongs
        # to someone else is a strong impersonation signal, e.g.
        # amazon.com.evil.test or accounts-google.example.net.
        if brand in host_labels:
            return 1

        # Preserve the previous protection for hyphenated brand lookalikes.
        if f"{brand}-" in registered_domain or f"-{brand}" in registered_domain:
            return 1

        if any(keyword in hostname for keyword in SUSPICIOUS_KEYWORDS):
            return 1

    return 0


# ============================================================
# SAFE DOMAIN LENGTH HELPER
# ============================================================

def domain_length_safe(
    hostname: str,
) -> bool:

    return len(
        hostname
    ) >= 20


# ============================================================
# V6 FEATURE EXTRACTION
# ============================================================

def extract_url_features(
    url: str,
) -> dict:

    if not isinstance(
        url,
        str,
    ):

        url = str(url)

    url = url.strip()

    if not url:

        raise ValueError(
            "URL cannot be empty."
        )

    parse_url = url

    # Add temporary scheme only for parsing.
    if not re.match(
        r"^[a-zA-Z][a-zA-Z0-9+.-]*://",
        parse_url,
    ):

        parse_url = (
            "http://"
            + parse_url
        )

    parsed = urlparse(
        parse_url
    )

    hostname = (
        parsed.hostname
        or ""
    ).lower()

    cleaned_hostname = (
        clean_hostname(
            hostname
        )
    )

    domain_parts = (
        cleaned_hostname.split(".")
        if cleaned_hostname
        else []
    )

    if len(domain_parts) >= 2:

        domain_name = (
            domain_parts[-2]
        )

    else:

        domain_name = (
            cleaned_hostname
        )

    path = parsed.path or ""

    # WARN-004 fix: percent-decode the path before keyword matching so that
    # hex-encoded evasion (e.g. %6C%6F%67%69%6E == "login") cannot bypass
    # the keyword extractor.
    path_decoded = unquote(path)

    query = parsed.query or ""

    fragment = (
        parsed.fragment
        or ""
    )

    full_lower = url.lower()

    # ========================================================
    # ORIGINAL V5 FEATURES
    # ========================================================

    hostname_length = len(
        hostname
    )

    domain_name_length = len(
        domain_name
    )

    number_of_subdomains = (
        count_subdomains(
            hostname
        )
    )

    number_of_domain_dots = (
        hostname.count(".")
    )

    domain_hyphen_count = (
        cleaned_hostname.count("-")
    )

    domain_digit_count = sum(
        char.isdigit()
        for char in cleaned_hostname
    )

    domain_letter_count = sum(
        char.isalpha()
        for char in cleaned_hostname
    )

    domain_special_chars = sum(
        not char.isalnum()
        and char != "."
        for char in cleaned_hostname
    )

    hostname_total = max(
        len(cleaned_hostname),
        1,
    )

    domain_digits_ratio = (
        domain_digit_count
        / hostname_total
    )

    domain_letters_ratio = (
        domain_letter_count
        / hostname_total
    )

    domain_entropy = (
        calculate_entropy(
            cleaned_hostname
        )
    )

    path_length = len(path)

    path_depth = len(
        [
            part
            for part in path.split("/")
            if part
        ]
    )

    path_keyword_count = (
        count_keyword_matches(
            path_decoded,
            SUSPICIOUS_KEYWORDS,
        )
    )

    path_entropy = (
        calculate_entropy(
            path
        )
    )

    suspicious_keyword_count = (
        count_keyword_matches(
            full_lower,
            SUSPICIOUS_KEYWORDS,
        )
    )

    domain_suspicious_keyword_count = (
        count_keyword_matches(
            cleaned_hostname,
            SUSPICIOUS_KEYWORDS,
        )
    )

    is_domain_ip = (
        is_ip_address(
            hostname
        )
    )

    has_punycode_domain = int(
        "xn--" in hostname
    )

    has_suspicious_tld = int(
        any(
            cleaned_hostname.endswith(
                tld
            )
            for tld in SUSPICIOUS_TLDS
        )
    )

    brand_count = 0

    for brand in BRANDS:

        if brand in full_lower:

            brand_count += 1

    brand_in_subdomain = 0

    subdomain_part = ""

    if len(domain_parts) > 2:

        subdomain_part = ".".join(
            domain_parts[:-2]
        )

    for brand in BRANDS:

        if brand in subdomain_part:

            brand_in_subdomain = 1

            break

    repeated_domain_characters = (
        count_repeated_characters(
            cleaned_hostname
        )
    )

    has_at_symbol = int(
        "@" in parsed.netloc
    )

    has_encoded_characters = int(
        "%" in url
    )

    has_double_slash_in_path = int(
        "//" in path
    )

    try:

        custom_port = parsed.port

    except ValueError:

        custom_port = None

    has_custom_port = int(
        custom_port is not None
    )

    has_query = int(
        bool(query)
    )

    has_fragment = int(
        bool(fragment)
    )

    has_javascript = int(
        "javascript:" in full_lower
    )

    has_data_scheme = int(
        full_lower.startswith(
            "data:"
        )
    )

    url_length = len(url)

    is_long_hostname = int(
        hostname_length > 50
    )

    is_long_path = int(
        path_length > 100
    )

    # ========================================================
    # NEW V6 FEATURES
    # ========================================================

    hostname_label_count = len(
        [
            label
            for label in hostname.split(".")
            if label
        ]
    )

    max_label_length = (
        max_hostname_label_length(
            hostname
        )
    )

    domain_hyphen_ratio = (
        domain_hyphen_count
        / max(
            len(cleaned_hostname),
            1,
        )
    )

    domain_digit_ratio = (
        domain_digit_count
        / max(
            len(cleaned_hostname),
            1,
        )
    )

    path_keyword_ratio = (
        path_keyword_count
        / max(
            path_depth,
            1,
        )
    )

    brand_impersonation = (
        detect_brand_impersonation(
            hostname
        )
    )

    suspicious_domain_structure = int(
        (
            number_of_subdomains >= 3
            and hostname_length >= 30
        )
        or
        (
            domain_hyphen_count >= 3
            and domain_length_safe(
                cleaned_hostname
            )
        )
        or
        (
            domain_digit_count >= 4
        )
    )

    # Hostname entropy — continuous DGA signal fed directly to ML model
    hostname_entropy = _shannon_entropy(cleaned_hostname)

    # ========================================================
    # RETURN FEATURES
    # ========================================================

    features = {

        # ----------------------------
        # V5 features
        # ----------------------------

        "hostname_length":
            hostname_length,

        "domain_name_length":
            domain_name_length,

        "number_of_subdomains":
            number_of_subdomains,

        "number_of_domain_dots":
            number_of_domain_dots,

        "domain_hyphen_count":
            domain_hyphen_count,

        "domain_digit_count":
            domain_digit_count,

        "domain_letter_count":
            domain_letter_count,

        "domain_special_chars":
            domain_special_chars,

        "domain_digits_ratio":
            domain_digits_ratio,

        "domain_letters_ratio":
            domain_letters_ratio,

        "domain_entropy":
            domain_entropy,

        "path_length":
            path_length,

        "path_depth":
            path_depth,

        "path_keyword_count":
            path_keyword_count,

        "path_entropy":
            path_entropy,

        "suspicious_keyword_count":
            suspicious_keyword_count,

        "domain_suspicious_keyword_count":
            domain_suspicious_keyword_count,

        "is_domain_ip":
            is_domain_ip,

        "has_punycode_domain":
            has_punycode_domain,

        "has_suspicious_tld":
            has_suspicious_tld,

        "brand_count":
            brand_count,

        "brand_in_subdomain":
            brand_in_subdomain,

        "repeated_domain_characters":
            repeated_domain_characters,

        "has_at_symbol":
            has_at_symbol,

        "has_encoded_characters":
            has_encoded_characters,

        "has_double_slash_in_path":
            has_double_slash_in_path,

        "has_custom_port":
            has_custom_port,

        "has_query":
            has_query,

        "has_fragment":
            has_fragment,

        "has_javascript":
            has_javascript,

        "has_data_scheme":
            has_data_scheme,

        "url_length":
            url_length,

        "is_long_hostname":
            is_long_hostname,

        "is_long_path":
            is_long_path,

        # ----------------------------
        # New V6 features
        # ----------------------------

        "hostname_label_count":
            hostname_label_count,

        "max_hostname_label_length":
            max_label_length,

        "domain_hyphen_ratio":
            domain_hyphen_ratio,

        "domain_digit_ratio":
            domain_digit_ratio,

        "path_keyword_ratio":
            path_keyword_ratio,

        "brand_impersonation":
            brand_impersonation,

        "suspicious_domain_structure":
            suspicious_domain_structure,

        "hostname_entropy":
            hostname_entropy,
    }

    return features


# ============================================================
# FEATURE ORDER
# ============================================================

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