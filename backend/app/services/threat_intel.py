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
from threading import Lock
from datetime import datetime, timezone
from typing import Optional
from urllib.parse import urlsplit

logger = logging.getLogger("url_detection.threat_intel")

# ---------------------------------------------------------------------------
# In-memory caches
# ---------------------------------------------------------------------------

# { url: (timestamp_float, result_or_None) }
_cache_lock = Lock()


def _remember(cache, key, entry):
    """Limit retained URL keys even when scans never repeat."""
    with _cache_lock:
        if len(cache) >= 2048 and key not in cache:
            cache.pop(next(iter(cache)))
        cache[key] = entry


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
    when unconfigured. Successful no-match and lookup failure are distinct.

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

        result = {"matches": data.get("matches", [])}

    except Exception as exc:
        logger.debug("Google Safe Browsing check failed for %r: %s", url, exc)
        return {"unavailable": True}

    _remember(_gsb_cache, url, (now, result))
    return result


# ---------------------------------------------------------------------------
# URLhaus threat feed + vetted test indicators (no API key required)
# ---------------------------------------------------------------------------

def check_urlhaus(url: str) -> Optional[dict]:
    """Query URLhaus (or local vetted threat indicators) for known malicious URLs.

    Return a match, no-match, rate-limit or unavailable result. None means disabled.
    Can be disabled by setting ``ENABLE_URLHAUS=false`` in the environment.
    """
    try:
        parsed = urlsplit(url)
        host = (parsed.hostname or "").lower().rstrip(".")
    except Exception:
        host = ""

    for indicator, (source, category) in _VETTED_THREAT_HOSTS.items():
        if host == indicator or host.endswith("." + indicator):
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
                logger.debug("URLhaus rate-limited (429)")
                result = {
                    "listed": None,          # None = unknown, not False
                    "rate_limited": True,
                    "source": "urlhaus",
                }
            elif resp.status_code in (401, 403):
                logger.debug("URLhaus authentication denied (HTTP %d)", resp.status_code)
                return {"listed": None, "unavailable": True, "source": "urlhaus",
                        "reason": "authentication_failed"}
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
                elif data.get("query_status") == "no_results":
                    result = {"listed": False, "source": "urlhaus"}
    except Exception as exc:
        logger.debug("URLhaus lookup failed (%s)", type(exc).__name__)
        result = None

    if result is None:
        return {"listed": None, "unavailable": True}
    if result.get("rate_limited"):
        return result
    _remember(_urlhaus_cache, url, (now, result))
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

    from .predictor import get_registered_domain, is_ip_address
    if is_ip_address(hostname) or "." not in hostname:
        return None
    registered_domain = get_registered_domain(hostname)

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

    _remember(_whois_cache, registered_domain, (now, age))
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
_unshorten_cache: dict[str, tuple[float, str, tuple[str, ...]]] = {}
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


def resolve_short_url(url: str, chain=None) -> str:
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
        ts, resolved, hops = cached
        if now - ts < _UNSHORTEN_CACHE_TTL:
            if chain is not None:
                chain.extend(hops)
            return resolved

    resolved = url
    try:
        from .content_inspector import inspect_public
        hops = []
        resolved, _ = inspect_public(url, method="HEAD", chain=hops)
    except Exception as exc:
        logger.debug("URL unshortening failed for %r: %s", url, exc)
        return url

    if chain is not None:
        chain.extend(hops)
    _remember(_unshorten_cache, url, (now, resolved, tuple(hops)))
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
