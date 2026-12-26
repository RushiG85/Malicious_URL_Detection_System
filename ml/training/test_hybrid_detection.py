"""Run with python ml/training/test_hybrid_detection.py after starting URL Shield.

The local API may contact destinations and reputation providers. Only supply
non-sensitive HTTP(S) URLs approved for live inspection. CSV columns: url,label
(benign/malicious or 0/1). No browser is launched or scan history saved.
"""
import argparse
import csv
import json
import sys
import time
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

import requests

ROOT = Path(__file__).resolve().parents[2]
VERDICTS = ("SAFE", "SUSPICIOUS", "MALICIOUS", "INCONCLUSIVE")
SIGNALS = ("ml", "url_rules", "threat", "html", "domain_age")
LABELS = {"0": "benign", "benign": "benign", "safe": "benign",
          "1": "malicious", "malicious": "malicious", "phishing": "malicious"}


def cases(path):
    if not path:
        for url in ("https://example.org/", "https://www.python.org/",
                    "https://www.youtube.com/", "https://www.linkedin.com/login/"):
            yield url, "expected_safe", False
        for url in ("https://google-account-verify.test/login",
                    "https://paypal-account-check.test/verify"):
            yield url, "synthetic_review", False
        # Exercise the extension signal path separately from actual page observations.
        yield "https://example.org/", "simulated_form", True
        return

    seen = {}
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if not {"url", "label"} <= set(reader.fieldnames or []):
            raise ValueError("CSV requires url,label columns")
        for row in reader:
            url = (row.get("url") or "").strip()
            label = LABELS.get((row.get("label") or "").strip().lower())
            parsed = urlsplit(url)
            if not label or parsed.scheme not in ("http", "https") or not parsed.hostname or parsed.username is not None:
                raise ValueError(f"Invalid URL or label at CSV line {reader.line_num}")
            if url in seen and seen[url] != label:
                raise ValueError(f"Conflicting labels at CSV line {reader.line_num}")
            seen[url] = label
    if not seen:
        raise ValueError("CSV has no cases")
    for url, label in seen.items():
        yield url, label, False


def analyze(session, base, url, simulated, *, live=True):
    payload = dict(url=url, fetch_content=live, include_domain_intel=live,
                   include_explanation=live, save_to_history=False, allow_inconclusive=True,
                   rendered_sensitive=simulated, rendered_unsafe_action=simulated)
    options = {"timeout": (5, 90), "allow_redirects": False} if live else {}
    response = session.post(base + "/api/v1/analyze", json=payload, **options)
    response.raise_for_status()
    data = response.json()
    verdict = data["status"]
    points = data["risk_components"]
    feeds = data["threat_check_status"]
    if verdict not in VERDICTS or not 0 <= data["risk_score"] <= 100:
        raise ValueError("Invalid verdict or score")
    if data["scan_id"] is not None or data["content_inspection_active"] != live:
        raise ValueError("Unexpected history or inspection setting")
    if abs(sum(points[k] for k in SIGNALS) - data["weighted_evidence"]) > 0.011:
        raise ValueError("Risk contributions do not match weighted evidence")
    checked = any(v in ("matched", "no_match") for v in feeds.values())
    if "matched" in feeds.values() and (verdict != "MALICIOUS" or data["risk_score"] < 92):
        raise ValueError("Confirmed threat override missing")
    intel = data["domain_intelligence"] or {}
    return {
        "verdict": verdict, "risk": data["risk_score"], "points": points,
        "weighted_evidence": data["weighted_evidence"], "source": data["final_decision_source"],
        "ml_percent": data["ml_phishing_probability"], "rule_status": data["rule_status"],
        "trusted_override": data["trusted_domain_override"], "html": data["content_inspection_status"],
        "html_failure": data.get("content_inspection_failure"),
        "html_score": data["content_inspection_score"], "feeds": feeds,
        "risk_weights_pct": data.get("risk_weights_pct"),
        "weight_mode": weight_mode(data, checked),
        "domain": intel.get("status", "unavailable"), "age_days": data["domain_age_days"],
        "domain_checks": {k: bool((intel.get(k) or {}).get("available")) for k in ("dns", "tls", "rdap")},
        "elapsed_ms": data["elapsed_ms"],
    }


def weight_mode(data, checked):
    weights = data.get("risk_weights_pct", {})
    missing_html = data["content_inspection_status"] == "failed" and weights.get("html") == 0
    if missing_html:
        return "html_share_to_rules" if checked else "threat_and_html_to_rules"
    return "standard" if checked else "threat_share_to_rules"


def metrics(matrix, positive):
    # Keep inconclusive responses outside binary metrics and report their coverage.
    def count(label, statuses):
        return sum(matrix[label][s] for s in statuses)

    negative = set(VERDICTS) - positive - {"INCONCLUSIVE"}
    tp, fn = count("malicious", positive), count("malicious", negative)
    fp, tn = count("benign", positive), count("benign", negative)

    def ratio(a, b):
        return round(100 * a / b, 3) if b else None

    return dict(tp=tp, tn=tn, fp=fp, fn=fn, accuracy_pct=ratio(tp+tn, tp+tn+fp+fn),
                precision_pct=ratio(tp, tp+fp), recall_pct=ratio(tp, tp+fn),
                f1_pct=ratio(2*tp, 2*tp+fp+fn), false_positive_pct=ratio(fp, fp+tn))


def summarize(rows, labeled):
    valid = [r for r in rows if "verdict" in r]
    matrix = {label: Counter() for label in ("benign", "malicious")} if labeled else {}
    for r in valid:
        matrix.setdefault(r["label"], Counter())[r["verdict"]] += 1
    decided = sum(r["verdict"] != "INCONCLUSIVE" for r in valid)
    report = dict(attempted=len(rows), errors=len(rows)-len(valid), conclusive=decided,
                  coverage_pct=round(100*decided/len(rows), 2), verdicts_by_label=matrix,
                  html=Counter(r["html"] for r in valid), domain=Counter(r["domain"] for r in valid),
                  age_known=sum(r["age_days"] is not None for r in valid),
                  weight_modes=Counter(r["weight_mode"] for r in valid),
                  trusted_overrides=sum(bool(r["trusted_override"]) for r in valid))
    report["providers"] = {k: Counter(r["feeds"].get(k, "missing") for r in valid)
                           for k in sorted({k for r in valid for k in r["feeds"]})}
    if labeled:
        report["conclusive_only"] = {
            "warning_or_malicious": metrics(matrix, {"SUSPICIOUS", "MALICIOUS"}),
            "malicious_only": metrics(matrix, {"MALICIOUS"}),
        }
    return report


def offline_sample(size):
    """Replay labeled holdout rows in-process. Never send dataset URLs to live services."""
    import logging
    from contextlib import ExitStack
    from unittest.mock import patch
    from fastapi.testclient import TestClient

    sys.path.insert(0, str(ROOT))
    from backend.app import main as server
    from backend.app.api import routes
    from ml.training.validate_model_v1_0 import saved_parts

    release = json.loads((ROOT / "ml/saved_models/url_model_v1_0.json").read_text())
    test = saved_parts(release)["test"]
    sample = test.sample(n=size, random_state=84)
    rows = []
    with ExitStack() as stack:
        # Only this isolated test process is modified. Local snapshots remain active.
        stack.enter_context(patch.object(routes.limiter, "enabled", False))
        for name in ("check_google_safe_browsing", "check_urlhaus", "get_domain_age_days"):
            stack.enter_context(patch.object(routes, name, return_value=None))
        stack.enter_context(patch.object(routes, "resolve_short_url", side_effect=lambda url, chain: url))
        stack.enter_context(patch("socket.getaddrinfo", side_effect=AssertionError("Unexpected DNS")))
        for name in ("httpx", routes.logger.name):
            stack.enter_context(patch.object(logging.getLogger(name), "disabled", True))
        client = TestClient(server.app)
        model = client.get("/health").json()["model"]
        if not model["sha256"] or model["sha256"] != release["sha256"]:
            raise ValueError("Production model unavailable or mismatched")
        for i, item in enumerate(sample.itertuples(), 1):
            row = dict(case=i, label=LABELS[str(int(item.label))])
            try:
                row.update(analyze(client, "", item.url, False, live=False))
            except (ValueError, KeyError, TypeError) as exc:
                row["error"] = type(exc).__name__
            rows.append(row)
            if i % 250 == 0:
                print("Scored", i, flush=True)
    return save_results(model, "offline holdout, seed 84, local feeds only", rows, True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--port", type=int, choices=(8000, 8001), default=8000)
    inputs = parser.add_mutually_exclusive_group()
    inputs.add_argument("--csv", type=Path, help="Approved live test cases with url,label columns")
    inputs.add_argument("--offline-sample", type=int, help="Replay N held-out URLs without live network checks")
    args = parser.parse_args()
    if args.offline_sample is not None:
        if not 1 <= args.offline_sample <= 120000:
            parser.error("Choose 1 to 120000 holdout rows")
        return offline_sample(args.offline_sample)
    base = f"http://127.0.0.1:{args.port}"
    print("Live API checks may contact sites and reputation providers. No browser is launched.")
    with requests.Session() as session:
        session.trust_env = False
        try:
            items = list(cases(args.csv))
            health = session.get(base + "/health", timeout=10, allow_redirects=False)
            health.raise_for_status()
            info = health.json()
            model = info["model"]
            release = json.loads((ROOT / "ml/saved_models/url_model_v1_0.json").read_text())
            if (info["status"] != "healthy" or model["sha256"] != release["sha256"]
                    or model["malicious_threshold"] != release["threshold"]):
                raise ValueError("Server is unhealthy or does not match the installed release")
        except (OSError, ValueError, KeyError, csv.Error) as exc:
            parser.error(f"Check the input and server at {base}: {exc}")
        print("Model", model["version"], model["sha256"][:12], "threshold", model["malicious_threshold"])
        rows = []
        for i, (url, label, simulated) in enumerate(items, 1):
            start = time.monotonic()
            row = dict(case=i, label=label, simulated_form=simulated)
            try:
                row.update(analyze(session, base, url, simulated))
                print(f"{i}/{len(items)} {label}: {row['verdict']} {row['risk']}/100 "
                      f"HTML={row['html']} weights={row['weight_mode']}", flush=True)
            except (requests.RequestException, ValueError, KeyError, TypeError) as exc:
                row["error"] = str(exc)
                print(f"{i}/{len(items)} ERROR: {exc}", flush=True)
            rows.append(row)
            if i < len(items):
                time.sleep(max(0, 1.1 - (time.monotonic() - start)))

    return save_results(model, args.csv.name if args.csv else "smoke fixtures", rows, args.csv is not None)


def save_results(model, source, rows, labeled):
    summary = summarize(rows, labeled)
    print(json.dumps(summary, indent=2))
    folder = ROOT / "test_results"
    folder.mkdir(exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    output = folder / f"hybrid_{stamp}.json"
    report = dict(model=model, input=source,
                  summary=summary, cases=rows)
    output.write_text(json.dumps(report, indent=2), encoding="utf8")
    print("Saved", output)
    return int(bool(summary["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
