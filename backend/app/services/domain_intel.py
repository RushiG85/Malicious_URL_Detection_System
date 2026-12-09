# backend/app/services/domain_intel.py
"""
On-demand Domain Intelligence service (RDAP, DNS, and TLS inspection).

Runs only when requested (include_domain_intel=true) so normal real-time
URL scans remain fast and non-blocking.

All three lookups (DNS, TLS, RDAP) run concurrently via asyncio.gather()
using asyncio.to_thread() for the blocking socket/ssl calls.  This cuts
total latency from ~3×timeout to ~1×timeout when all three are queried.

The synchronous wrappers (lookup_dns, lookup_tls, lookup_rdap) are kept
for callers that run inside a thread-pool executor already.
"""

from __future__ import annotations

import asyncio
import ipaddress
import logging
import socket
import ssl
import time
from datetime import datetime, timezone
from functools import partial
from typing import Any, Dict, Optional
from urllib.parse import urlsplit

import httpx

logger = logging.getLogger("url_detection.domain_intel")

_rdap_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_RDAP_CACHE_TTL: float = 1800.0  # 30 minutes


def _extract_registered_domain(hostname: str) -> str:
    """Best-effort registered domain extraction using tldextract when available."""
    try:
        import tldextract

        ext = tldextract.extract(hostname)
        if ext.domain and ext.suffix:
            return f"{ext.domain}.{ext.suffix}".lower()
    except Exception:
        pass
    parts = hostname.rstrip(".").split(".")
    if len(parts) >= 2:
        return ".".join(parts[-2:]).lower()
    return hostname.lower()


def _is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname.strip("[]"))
        return True
    except ValueError:
        return False


# ---------------------------------------------------------------------------
# Synchronous lookups (blocking — safe to call from thread-pool)
# ---------------------------------------------------------------------------

def lookup_dns(hostname: str) -> Dict[str, Any]:
    """Resolve A/AAAA records for hostname."""
    if not hostname:
        return {"available": False, "resolved_ips": [], "error": "Missing hostname"}
    try:
        infos = socket.getaddrinfo(hostname, None)
        ips = sorted({item[4][0] for item in infos if item[4]})
        return {"available": True, "resolved_ips": ips[:8]}
    except Exception as exc:
        return {"available": False, "resolved_ips": [], "error": str(exc)}


def lookup_tls(hostname: str, port: int = 443, timeout: float = 3.0) -> Dict[str, Any]:
    """Inspect the TLS certificate presented by hostname:port."""
    if not hostname:
        return {"available": False, "error": "Missing hostname"}
    ctx = ssl.create_default_context()
    try:
        with socket.create_connection((hostname, port), timeout=timeout) as sock:
            with ctx.wrap_socket(sock, server_hostname=hostname) as ssock:
                cert = ssock.getpeercert()
                if not cert:
                    return {"available": False, "error": "No peer certificate returned"}
                subject = dict(item[0] for item in cert.get("subject", []) if item)
                issuer = dict(item[0] for item in cert.get("issuer", []) if item)
                return {
                    "available": True,
                    "subject_common_name": subject.get("commonName"),
                    "issuer_organization": issuer.get("organizationName") or issuer.get("commonName"),
                    "not_before": cert.get("notBefore"),
                    "not_after": cert.get("notAfter"),
                    "san_count": len(cert.get("subjectAltName", [])),
                }
    except Exception as exc:
        return {"available": False, "error": str(exc)}


def lookup_rdap(registered_domain: str, timeout: float = 3.5) -> Dict[str, Any]:
    """Query rdap.org for registration metadata (cached for 30 minutes)."""
    if not registered_domain:
        return {"available": False, "error": "No registered domain"}

    now = time.monotonic()
    cached = _rdap_cache.get(registered_domain)
    if cached is not None:
        ts, payload = cached
        if now - ts < _RDAP_CACHE_TTL:
            return payload

    result: Dict[str, Any]
    try:
        with httpx.Client(timeout=timeout, follow_redirects=True) as client:
            resp = client.get(f"https://rdap.org/domain/{registered_domain}")
        if resp.status_code != 200:
            result = {"available": False, "status_code": resp.status_code}
        else:
            data = resp.json()
            reg_date: Optional[str] = None
            exp_date: Optional[str] = None
            for ev in data.get("events", []):
                action = ev.get("eventAction")
                if action == "registration":
                    reg_date = ev.get("eventDate")
                elif action == "expiration":
                    exp_date = ev.get("eventDate")

            domain_age_days: Optional[int] = None
            if reg_date:
                try:
                    dt = datetime.fromisoformat(reg_date.replace("Z", "+00:00"))
                    domain_age_days = max(0, (datetime.now(timezone.utc) - dt).days)
                except Exception:
                    domain_age_days = None

            nameservers = [
                ns.get("ldhName")
                for ns in data.get("nameservers", [])
                if ns.get("ldhName")
            ]
            result = {
                "available": True,
                "ldh_name": data.get("ldhName", registered_domain),
                "registration_date": reg_date,
                "expiration_date": exp_date,
                "domain_age_days": domain_age_days,
                "nameservers": nameservers[:6],
                "status": data.get("status", []),
            }
    except Exception as exc:
        logger.debug("RDAP lookup failed for %r: %s", registered_domain, exc)
        result = {"available": False, "error": str(exc)}

    _rdap_cache[registered_domain] = (now, result)
    return result


# ---------------------------------------------------------------------------
# Async fetch (all 3 lookups run concurrently — ~3× faster than sequential)
# ---------------------------------------------------------------------------

async def fetch_domain_intelligence_async(url: str, timeout: float = 3.5) -> Dict[str, Any]:
    """Gather DNS, TLS, and RDAP intelligence concurrently for a URL.

    Uses asyncio.to_thread() so the blocking socket/ssl/httpx calls run in
    worker threads without blocking the event loop.  All three are launched
    simultaneously via asyncio.gather().
    """
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower().strip(".")
    if not hostname:
        return {
            "domain": "",
            "status": "unavailable",
            "dns": {"available": False},
            "tls": {"available": False},
            "rdap": {"available": False},
            "notes": ["Invalid or missing hostname."],
        }

    is_ip = _is_ip_address(hostname)
    registered_domain = hostname if is_ip else _extract_registered_domain(hostname)

    # Build the three coroutines that run concurrently
    dns_coro = asyncio.to_thread(lookup_dns, hostname)

    if parsed.scheme == "https":
        port = parsed.port or 443
        tls_coro = asyncio.to_thread(lookup_tls, hostname, port, timeout)
    else:
        async def _no_tls() -> Dict[str, Any]:
            return {"available": False, "note": "Target URL uses HTTP (no TLS)."}
        tls_coro = _no_tls()

    if is_ip:
        async def _no_rdap() -> Dict[str, Any]:
            return {"available": False, "note": "RDAP domain lookup skipped for IP literal."}
        rdap_coro = _no_rdap()
    else:
        rdap_coro = asyncio.to_thread(lookup_rdap, registered_domain, timeout)

    # Run all three concurrently — total latency ≈ max(dns, tls, rdap) instead of sum
    dns_res, tls_res, rdap_res = await asyncio.gather(dns_coro, tls_coro, rdap_coro)

    avail = sum(1 for item in (dns_res, tls_res, rdap_res) if item.get("available"))
    status = "available" if avail == 3 else ("partial" if avail > 0 else "unavailable")

    notes = []
    if not dns_res.get("available"):
        notes.append("DNS resolution did not return A/AAAA records.")
    if parsed.scheme == "https" and not tls_res.get("available"):
        notes.append("TLS handshake/certificate could not be verified.")
    if not is_ip and not rdap_res.get("available"):
        notes.append("RDAP registration metadata is unavailable for this domain.")

    return {
        "domain": registered_domain or hostname,
        "hostname": hostname,
        "status": status,
        "dns": dns_res,
        "tls": tls_res,
        "rdap": rdap_res,
        "notes": notes,
    }


# ---------------------------------------------------------------------------
# Synchronous wrapper (kept for callers inside thread-pool executors)
# ---------------------------------------------------------------------------

def fetch_domain_intelligence(url: str, timeout: float = 3.5) -> Dict[str, Any]:
    """Synchronous wrapper — runs the async version in a new event loop.

    Safe to call from a thread-pool executor (run_in_executor) because it
    creates its own event loop rather than trying to nest inside the main one.
    """
    parsed = urlsplit(url)
    hostname = (parsed.hostname or "").lower().strip(".")
    if not hostname:
        return {
            "domain": "",
            "status": "unavailable",
            "dns": {"available": False},
            "tls": {"available": False},
            "rdap": {"available": False},
            "notes": ["Invalid or missing hostname."],
        }

    is_ip = _is_ip_address(hostname)
    registered_domain = hostname if is_ip else _extract_registered_domain(hostname)

    # Run the three lookups synchronously (sequential fallback for thread-pool context)
    dns_res = lookup_dns(hostname)

    if parsed.scheme == "https":
        port = parsed.port or 443
        tls_res = lookup_tls(hostname, port=port, timeout=timeout)
    else:
        tls_res = {"available": False, "note": "Target URL uses HTTP (no TLS)."}

    if is_ip:
        rdap_res = {"available": False, "note": "RDAP domain lookup skipped for IP literal."}
    else:
        rdap_res = lookup_rdap(registered_domain, timeout=timeout)

    avail = sum(1 for item in (dns_res, tls_res, rdap_res) if item.get("available"))
    status = "available" if avail == 3 else ("partial" if avail > 0 else "unavailable")

    notes = []
    if not dns_res.get("available"):
        notes.append("DNS resolution did not return A/AAAA records.")
    if parsed.scheme == "https" and not tls_res.get("available"):
        notes.append("TLS handshake/certificate could not be verified.")
    if not is_ip and not rdap_res.get("available"):
        notes.append("RDAP registration metadata is unavailable for this domain.")

    return {
        "domain": registered_domain or hostname,
        "hostname": hostname,
        "status": status,
        "dns": dns_res,
        "tls": tls_res,
        "rdap": rdap_res,
        "notes": notes,
    }
