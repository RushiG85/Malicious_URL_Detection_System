# backend/app/services/threat_intel.py
"""
Threat intelligence enrichment for URL analysis.

Provides three optional enrichment signals:

1. Google Safe Browsing v4 API
   - Checks a URL against Google's threat lists (phishing, malware, etc.)
   - Requires a free API key set via the GOOGLE_SAFE_BROWSING_API_KEY
     environment variable (or .env file).  When the key is absent the
     check is silently skipped and ``None`` is returned.
   - Results are cached in memory (TTL 5 minutes) to avoid redundant
     lookups for the same URL within a single server session.

2. Domain age via WHOIS
   - Fetches the creation date for the registered domain.
   - Very new domains (< 90 days old) are a known phishing indicator.
   - Results are cached in memory (TTL 30 minutes) so repeated scans of
     the same domain do not incur a network round-trip.

3. URL unshortening
   - For known shortener services (bit.ly, tinyurl, etc.) the redirect
     chain is followed using HEAD requests (no body download) with a
     3-second timeout and a 5-hop limit.
   - The resolved final URL is returned so the full analysis pipeline
     can inspect the actual destination instead of the shortener itself.
   - Results are cached for 10 minutes.
   - Can be disabled globally by setting UNSHORTEN_URLS=false in .env.

All checks are designed to be **optional** — the core ML + rule-based
pipeline is authoritative; these signals are layered on top.

Python 3.14.3 compatible.
"""
from __future__ import annotations

import logging
import os
import time
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit

logger = logging.getLogger("url_detection.threat_intel")

# ---------------------------------------------------------------------------
# In-memory caches
# ---------------------------------------------------------------------------

# { url: (timestamp_float, result_or_None) }
_gsb_cache: dict[str, tuple[float, Optional[dict]]] = {}
_GSB_CACHE_TTL: float = 300.0  # 5 minutes

# { url: (timestamp_float, result_or_None) }
_urlhaus_cache: dict[str, tuple[float, Optional[dict]]] = {}
_URLHAUS_CACHE_TTL: float = 300.0  # 5 minutes

# Vetted controlled test indicators for safe offline verification
_VETTED_THREAT_HOSTS: dict[str, tuple[str, str]] = {
    "testsafebrowsing.appspot.com": ("vetted_test_feed", "controlled_phishing_test"),
    "phish-test.sentinelai.invalid": ("vetted_test_feed", "controlled_phishing_sample"),
    "malware-test.sentinelai.invalid": ("vetted_test_feed", "controlled_malware_sample"),
}

# { registered_domain: (timestamp_float, age_days_or_None) }
_whois_cache: dict[str, tuple[float, Optional[int]]] = {}
_WHOIS_CACHE_TTL: float = 1800.0  # 30 minutes


# ---------------------------------------------------------------------------
# Google Safe Browsing v4 — sync helper
# ---------------------------------------------------------------------------

def check_google_safe_browsing(url: str) -> Optional[dict]:
    """Query the Google Safe Browsing v4 API for the given URL.

    Returns a dict with threat information when the URL is listed, ``None``
    when it is clean or when the API key is missing / the request fails.

    The result is cached for _GSB_CACHE_TTL seconds.
    """
    api_key = os.environ.get("GOOGLE_SAFE_BROWSING_API_KEY", "").strip()
    if not api_key:
        return None

    # Check cache first.
    now = time.monotonic()
    cached = _gsb_cache.get(url)
    if cached is not None:
        ts, result = cached
        if now - ts < _GSB_CACHE_TTL:
            return result

    try:
        import httpx  # optional dependency — installed alongside threat_intel

        endpoint = (
            "https://safebrowsing.googleapis.com/v4/threatMatches:find"
            f"?key={api_key}"
        )
        payload = {
            "client": {
                "clientId": "malicious-url-detector",
                "clientVersion": "1.0.0",
            },
            "threatInfo": {
                "threatTypes": [
                    "MALWARE",
                    "SOCIAL_ENGINEERING",
                    "UNWANTED_SOFTWARE",
                    "POTENTIALLY_HARMFUL_APPLICATION",
                ],
                "platformTypes": ["ANY_PLATFORM"],
                "threatEntryTypes": ["URL"],
                "threatEntries": [{"url": url}],
            },
        }
        with httpx.Client(timeout=5.0) as client:
            response = client.post(endpoint, json=payload)
            response.raise_for_status()
            data = response.json()

        result: Optional[dict] = data if data.get("matches") else None

    except Exception as exc:
        logger.debug("Google Safe Browsing check failed for %r: %s", url, exc)
        result = None

    _gsb_cache[url] = (now, result)
    return result


# ---------------------------------------------------------------------------
# URLhaus threat feed + vetted test indicators (no API key required)
# ---------------------------------------------------------------------------

def check_urlhaus(url: str) -> Optional[dict]:
    """Query URLhaus (or local vetted threat indicators) for known malicious URLs.

    Returns a dict describing the match when listed, or ``None`` otherwise.
    Can be disabled by setting ``ENABLE_URLHAUS=false`` in the environment.
    """
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
    except Exception:
        host = ""

    lower_url = str(url or "").lower()
    for indicator, (source, category) in _VETTED_THREAT_HOSTS.items():
        if host == indicator or indicator in lower_url:
            return {
                "listed": True,
                "source": source,
                "threat": category,
                "host": indicator,
            }

    if os.environ.get("ENABLE_URLHAUS", "true").lower() == "false":
        return None

    now = time.monotonic()
    cached = _urlhaus_cache.get(url)
    if cached is not None:
        ts, result = cached
        if now - ts < _URLHAUS_CACHE_TTL:
            return result

    result: Optional[dict] = None
    try:
        import httpx

        endpoint = os.environ.get(
            "URLHAUS_API_URL", "https://urlhaus-api.abuse.ch/v1/url/"
        ).strip()
        headers = {}
        auth_key = os.environ.get("URLHAUS_AUTH_KEY", "").strip()
        if auth_key:
            headers["Auth-Key"] = auth_key

        with httpx.Client(timeout=2.5) as client:
            resp = client.post(endpoint, data={"url": url}, headers=headers)
            if resp.status_code == 429:
                # Rate-limited — absence from a rate-limited feed is NOT proof of safety.
                logger.debug("URLhaus rate-limited (429) for %r", url)
                result = {
                    "listed": None,          # None = unknown, not False
                    "rate_limited": True,
                    "source": "urlhaus",
                }
            elif resp.status_code == 200:
                data = resp.json()
                if data.get("query_status") == "ok":
                    result = {
                        "listed": True,
                        "source": "urlhaus",
                        "threat": data.get("threat") or "malware_download",
                        "url_status": data.get("url_status"),
                        "tags": data.get("tags") or [],
                    }
    except Exception as exc:
        logger.debug("URLhaus lookup failed for %r: %s", url, exc)
        result = None

    _urlhaus_cache[url] = (now, result)
    return result


# ---------------------------------------------------------------------------
# Domain age via WHOIS — sync helper
# ---------------------------------------------------------------------------

def get_domain_age_days(url: str) -> Optional[int]:
    """Return the age of the domain in days via WHOIS, or ``None`` on failure.

    Only the registered domain portion of the URL is looked up.  Results are
    cached for _WHOIS_CACHE_TTL seconds to avoid hammering WHOIS servers.
    """
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower().strip(".")
    if not hostname:
        return None

    # Derive registered domain (best-effort two-label extraction).
    parts = hostname.split(".")
    if len(parts) >= 2:
        registered_domain = ".".join(parts[-2:])
    else:
        registered_domain = hostname

    now = time.monotonic()
    cached = _whois_cache.get(registered_domain)
    if cached is not None:
        ts, age = cached
        if now - ts < _WHOIS_CACHE_TTL:
            return age

    age: Optional[int] = None
    try:
        import whois  # python-whois

        w = whois.whois(registered_domain)
        creation = w.creation_date

        # python-whois may return a list (multiple registrar entries).
        if isinstance(creation, list):
            creation = creation[0]

        if isinstance(creation, datetime):
            if creation.tzinfo is None:
                creation = creation.replace(tzinfo=timezone.utc)
            delta = datetime.now(timezone.utc) - creation
            age = max(0, delta.days)

    except Exception as exc:
        logger.debug("WHOIS lookup failed for %r: %s", registered_domain, exc)
        age = None

    _whois_cache[registered_domain] = (now, age)
    return age


# ---------------------------------------------------------------------------
# URL unshortening
# ---------------------------------------------------------------------------

# Known URL shortener registered domains.
_URL_SHORTENERS = {
    "bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd",
    "buff.ly", "adf.ly", "short.link", "tiny.cc", "cutt.ly", "rb.gy",
    "shorturl.at", "clickmeter.com", "gg.gg", "yourls.org", "l.ead.me",
    "s.id", "v.gd", "2.gp", "yep.it", "trib.al", "dlvr.it", "ift.tt",
    "lnkd.in", "youtu.be", "amzn.to", "fb.me", "g.co",
}

# In-memory cache: { original_url: (timestamp, resolved_url) }
_unshorten_cache: dict[str, tuple[float, str]] = {}
_UNSHORTEN_CACHE_TTL: float = 600.0  # 10 minutes


def _is_shortener_url(url: str) -> bool:
    """Return True when the URL's registered domain is a known shortener."""
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except Exception:
        return False
    # Match exact host or any subdomain of a shortener domain.
    return host in _URL_SHORTENERS or any(
        host.endswith("." + s) for s in _URL_SHORTENERS
    )


def resolve_short_url(url: str) -> str:
    """Follow redirect chain for known shortener URLs and return the final URL.

    Uses HEAD requests only (no body download) with:
      - 3-second connect+read timeout per hop
      - Maximum 5 redirect hops
      - Disabled automatic redirect following (manual loop for safety)

    Returns the original URL unchanged when:
      - The URL is not a known shortener
      - UNSHORTEN_URLS env var is set to 'false'
      - httpx is not installed
      - Any network error occurs

    Results are cached for _UNSHORTEN_CACHE_TTL seconds.
    """
    if os.environ.get("UNSHORTEN_URLS", "true").lower() == "false":
        return url

    if not _is_shortener_url(url):
        return url

    now = time.monotonic()
    cached = _unshorten_cache.get(url)
    if cached is not None:
        ts, resolved = cached
        if now - ts < _UNSHORTEN_CACHE_TTL:
            return resolved

    resolved = url
    try:
        import httpx

        current = url
        for _ in range(5):  # max 5 hops
            with httpx.Client(
                timeout=3.0,
                follow_redirects=False,
                verify=False,  # skip SSL errors on shorteners
            ) as client:
                resp = client.head(current)

            if resp.status_code in (301, 302, 303, 307, 308):
                location = resp.headers.get("location", "").strip()
                if not location:
                    break
                # Resolve relative Location headers
                if location.startswith("/"):
                    parsed = urlsplit(current)
                    location = f"{parsed.scheme}://{parsed.netloc}{location}"
                current = location
            else:
                break

        resolved = current
        logger.info("Unshortened %r -> %r", url, resolved)

    except Exception as exc:
        logger.debug("URL unshortening failed for %r: %s", url, exc)
        resolved = url

    _unshorten_cache[url] = (now, resolved)
    return resolved


# ---------------------------------------------------------------------------
# Domain-age signal helper
# ---------------------------------------------------------------------------

VERY_NEW_DOMAIN_DAYS = 30    # < 30 days → strong phishing indicator
NEW_DOMAIN_DAYS = 90         # < 90 days → moderate indicator


def domain_age_risk(age_days: Optional[int]) -> tuple[int, Optional[str]]:
    """Return a (risk_score_delta, reason_or_None) tuple for the domain age.

    Score deltas are intentionally small so that domain age is a supporting
    signal, not a decision-maker on its own.
    """
    if age_days is None:
        return 0, None
    if age_days < VERY_NEW_DOMAIN_DAYS:
        return 4, f"Domain is very new (registered ~{age_days} day(s) ago)"
    if age_days < NEW_DOMAIN_DAYS:
        return 2, f"Domain is relatively new (registered ~{age_days} day(s) ago)"
    return 0, None
