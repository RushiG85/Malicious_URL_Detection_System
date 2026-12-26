"""Bounded, direct public HTTP(S) requests for optional analysis only."""
import http.client
import ipaddress
import re
import socket
import ssl
import time
from functools import lru_cache

import certifi
import idna
from urllib.parse import urljoin, urlsplit


@lru_cache(maxsize=1)
def verified_tls_context():
    """Retain system trust and supplement missing public roots on Windows."""
    context = ssl.create_default_context()
    context.load_verify_locations(cafile=certifi.where())
    return context


class PageUnavailable(ValueError):
    """Report a fetch failure without exposing the requested URL."""

    def __init__(self, reason):
        self.reason = reason
        super().__init__(reason)


def public_address(host, port):
    if port not in (80, 443) or not host or "%" in host:
        raise ValueError("Unsupported inspection destination")
    records = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
    addresses = [ipaddress.ip_address(r[4][0]) for r in records]
    if not addresses or any(not ip.is_global or ip.is_multicast or ip.is_reserved
                            or getattr(ip, "ipv4_mapped", None) for ip in addresses):
        raise ValueError("Destination is not public")
    return str(addresses[0])


def inspect_public(url, method="GET", *, chain=None):
    deadline = time.monotonic() + (6 if method == "GET" else 3)
    visited = set()
    for _ in range(5):
        if url in visited or len(url) > 8192:
            raise ValueError("Loop or oversized redirect")
        visited.add(url)
        if chain is not None:
            chain.append(url)
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or parsed.username is not None or "\\" in parsed.netloc:
            raise ValueError("Unsupported inspection URL")
        secure = parsed.scheme == "https"
        port = parsed.port if parsed.port is not None else (443 if secure else 80)
        host = parsed.hostname or ""
        if not host.isascii():
            host = idna.encode(host, uts46=True).decode("ascii")
        address = public_address(host, port)
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            raise TimeoutError()
        if secure:
            connection = http.client.HTTPSConnection(
                host, port, timeout=remaining, context=verified_tls_context()
            )
        else:
            connection = http.client.HTTPConnection(host, port, timeout=remaining)
        # Pin the checked address, keeping the original Host and TLS server name.
        connection._create_connection = lambda *args, **kwargs: socket.create_connection(
            (address, port), timeout=remaining)
        try:
            path = parsed.path or "/"
            if parsed.query:
                path += "?" + parsed.query
            connection.request(method, path, headers={"Accept-Encoding": "identity"})
            with connection.getresponse() as response:
                location = response.getheader("Location")
                if response.status in (301, 302, 303, 307, 308) and location:
                    url = urljoin(url, location)
                    continue
                if method == "HEAD":
                    if response.status >= 400 and len(visited) == 1:
                        raise ValueError("Short link did not resolve")
                    return url, ""
                if response.status != 200:
                    raise PageUnavailable(f"http_{response.status}")
                if response.headers.get_content_type() not in (
                    "text/html", "application/xhtml+xml"
                ):
                    raise PageUnavailable("non_html")
                body = bytearray()
                while len(body) < 51200:
                    if time.monotonic() >= deadline:
                        raise TimeoutError()
                    if connection.sock is not None:
                        connection.sock.settimeout(max(0.01, deadline - time.monotonic()))
                    chunk = response.read1(min(8192, 51200 - len(body)))
                    if not chunk:
                        break
                    body.extend(chunk)
                return url, body.decode("utf-8", errors="replace")
        finally:
            connection.close()
    raise ValueError("Redirect limit reached")


def form_signals(destination, html, flags=None):
    """Parse HTML without running scripts or retaining any input values."""
    from html.parser import HTMLParser
    from .predictor import get_registered_domain

    class Forms(HTMLParser):
        def __init__(self):
            super().__init__()
            self.base = None
            self.current = None
            self.actions = {}
            self.sensitive = set()
            self.password = False
            self.frames = []
            self.article_content = self.embedded = False

        def handle_endtag(self, tag):
            if tag == "form":
                self.current = None

        def handle_starttag(self, tag, attrs):
            attrs = {k: v or "" for k, v in attrs if k != "value"}
            if tag == "base" and self.base is None and attrs.get("href"):
                self.base = urljoin(destination, attrs["href"])
            if tag in ("article", "main", "h1") or attrs.get("role") == "main":
                self.article_content = True
            if tag in ("object", "embed", "iframe", "frame") or (tag == "meta" and attrs.get("http-equiv", "").lower() == "refresh"):
                self.embedded = True
            if tag == "iframe":
                style = re.sub(r"\s+", "", attrs.get("style", "").lower())
                hidden = ("hidden" in attrs or "display:none" in style or "visibility:hidden" in style
                          or any(re.fullmatch(r"0(?:px|%)?", attrs.get(key, "").strip())
                                 for key in ("height", "width")))
                if hidden:
                    self.frames.append((attrs.get("src", ""), "srcdoc" in attrs))
            if tag == "form":
                self.current = attrs.get("id") or object()
                self.actions.setdefault(self.current, set()).add(attrs.get("action") or destination)
            if tag not in ("input", "button"):
                return
            owner = attrs.get("form") or self.current
            if "formaction" in attrs:
                self.actions.setdefault(owner, set()).add(attrs["formaction"] or destination)
            if tag == "input":
                password = attrs.get("type", "").lower() == "password"
                self.password |= password
                if password or set(attrs.get("autocomplete", "").lower().split()) & {
                        "one-time-code", "cc-number", "cc-csc", "current-password", "new-password"}:
                    self.sensitive.add(owner)

    page = Forms()
    page.feed(html)
    page.close()
    domain = get_registered_domain(urlsplit(destination).hostname or "")
    remote = insecure = sensitive_remote = False
    for owner, actions in page.actions.items():
        for action in actions:
            target = urlsplit(urljoin(page.base or destination, action.strip().replace(chr(92), "/")))
            if target.scheme not in ("http", "https"):
                continue
            external = get_registered_domain(target.hostname or "") != domain
            remote |= external
            if owner in page.sensitive:
                sensitive_remote |= external
                insecure |= target.scheme == "http"
    score, reasons = 0, []
    for src, inline in page.frames:
        frame = urlsplit(urljoin(page.base or destination, src))
        if inline or frame.scheme != "https" or frame.hostname != urlsplit(destination).hostname:
            score += 2
            reasons.append("Hidden frame uses external, inline or insecure content")
            break
    if flags is not None:
        flags["article_content"] = page.article_content
        flags["embedded"] = page.embedded
        flags["has_form"] = bool(page.actions or page.sensitive)
        flags["has_hidden_frame"] = bool(page.frames)
        flags["sensitive_transfer"] = sensitive_remote or insecure
    if page.sensitive:
        score += 2
        reasons.append("Page contains a password input field" if page.password else "Page requests a verification code or payment details")
    if remote:
        score += 4 if sensitive_remote else 1
        reasons.append("Sensitive form submits to a different domain" if sensitive_remote else "Form submits to a different domain")
    if insecure:
        score += 4
        reasons.append("Sensitive form submits over unencrypted HTTP")
    return score, reasons
