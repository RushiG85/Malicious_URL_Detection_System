"""Short-lived, exact-URL OpenPhish cache. No scan-time external requests."""

import asyncio
from functools import lru_cache
import logging
import re
import tempfile
import hashlib
import json
from pathlib import Path
import time

SNAPSHOT = Path(__file__).resolve().parents[3] / "data" / "openphish_cache.json"
TTL_SECONDS = 86400
logger = logging.getLogger(__name__)
PHISHING_DB = SNAPSHOT.with_name("phishing_database_cache.json")
FEED_URLS = {
    "openphish": "https://raw.githubusercontent.com/openphish/public_feed/refs/heads/main/feed.txt",
    "phishing_database": "https://raw.githubusercontent.com/Phishing-Database/Phishing.Database/master/phishing-links-ACTIVE/phishing-links-ACTIVE.manifest.txt",
}


def fingerprint(url):
    return hashlib.sha256(url.strip().encode("utf8")).hexdigest()


def feed_parts(manifest):
    names = list(dict.fromkeys(line.strip() for line in manifest.splitlines() if line.strip()))
    if not names or not all(re.fullmatch(r"phishing-links-ACTIVE[0-9]+[.]txt", name) for name in names):
        raise ValueError("Invalid phishing database manifest")
    root = FEED_URLS["phishing_database"].rsplit("/", 1)[0]
    return [f"{root}/{name}" for name in names]


def refresh(source="openphish"):
    import httpx

    path = SNAPSHOT if source == "openphish" else PHISHING_DB
    hashes = set()
    with httpx.Client(timeout=30) as client:
        urls = [FEED_URLS[source]]
        if source == "phishing_database":
            manifest = client.get(urls[0])
            manifest.raise_for_status()
            urls = feed_parts(manifest.text)
        for url in urls:
            valid = False
            with client.stream("GET", url) as response:
                response.raise_for_status()
                for line in response.iter_lines():
                    line = line.strip()
                    if line.startswith(("http://", "https://")) and len(line) <= 2048:
                        hashes.add(fingerprint(line))
                        valid = True
            if not valid:
                raise ValueError("Empty feed part. Keeping the previous cache.")
    path.parent.mkdir(exist_ok=True)
    with tempfile.NamedTemporaryFile(dir=path.parent, suffix=".tmp", delete=False) as stream:
        tmp = Path(stream.name)
    try:
        tmp.write_text(json.dumps(dict(fetched=time.time(), hashes=sorted(hashes))), encoding="utf8")
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)
    return len(hashes)


@lru_cache(maxsize=2)
def _read(path, modification_time):
    record = json.loads(path.read_text(encoding="utf8"))
    return float(record["fetched"]), frozenset(record["hashes"])


def lookup(url, path=None):
    path = SNAPSHOT if path is None else path
    try:
        fetched, hashes = _read(path, path.stat().st_mtime_ns)
        if 0 <= time.time() - fetched < TTL_SECONDS:
            return fingerprint(url) in hashes
        return None
    except (OSError, ValueError, KeyError, TypeError):
        return None


def listed(url):
    return lookup(url) is True


def database_lookup(url):
    return lookup(url, PHISHING_DB)


def refresh_due(source, path):
    try:
        fetched, hashes = _read(path, path.stat().st_mtime_ns)
        if hashes and 0 <= time.time() - fetched < TTL_SECONDS / 2:
            return
    except (OSError, ValueError, KeyError, TypeError):
        pass
    count = refresh(source)
    logger.info("Refreshed %s with %d unique indicators", source, count)


async def maintain_feeds():
    """Refresh each feed after 12 hours and retry failures every 15 minutes."""
    while True:
        for source, path in (("openphish", SNAPSHOT), ("phishing_database", PHISHING_DB)):
            try:
                await asyncio.to_thread(refresh_due, source, path)
            except Exception as exc:
                status = getattr(getattr(exc, "response", None), "status_code", None)
                logger.warning("Refresh failed for %s (%s, HTTP %s). Retrying in 15 minutes",
                               source, type(exc).__name__, status or "unknown")
        await asyncio.sleep(900)


if __name__ == "__main__":
    import argparse

    parser = argparse.ArgumentParser()
    parser.add_argument("--source", choices=FEED_URLS, default="openphish")
    source = parser.parse_args().source
    print(source, "fresh indicators:", refresh(source))
