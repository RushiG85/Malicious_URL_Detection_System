"""Validate saved models offline without training.

python ml/training/validate_model_v1_0.py  # replay the sole training run or installed release
python -m ml.training.validate_model_v1_0 --sha256 <trusted candidate digest>
python -m ml.training.validate_model_v1_0 --csv labeled_urls.csv
With --csv and no digest, score the pinned production release. CSV columns: url,label.
"""

import argparse
import csv
import json
from pathlib import Path
import re
import sys

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.services.model_registry import MODEL_FILE, MODEL_SHA256, load_verified
from backend.app.services.model_service import probability
from ml.training import train_model_v1_0 as trainer


def labeled_records(path, since=None):
    from datetime import datetime, timezone

    labels = {
        "0": 0,
        "1": 1,
        "good": 0,
        "bad": 1,
        "benign": 0,
        "malicious": 1,
        "phishing": 1,
        "defacement": 1,
        "malware": 1,
    }
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if since and "timestamp" not in (reader.fieldnames or []):
            raise ValueError("--since requires an ISO-8601 timestamp column")
        for row in reader:
            if since:
                stamp = datetime.fromisoformat(row["timestamp"].strip())
                day = stamp.astimezone(timezone.utc).date() if stamp.tzinfo else stamp.date()
                if day < since:
                    continue
            label = (row.get("label") or row.get("Label") or row.get("type") or "").lower().strip()
            if label not in labels or not ("url" in row or "URL" in row):
                raise ValueError(f"Expected URL and binary label at line {reader.line_num}")
            yield row.get("url") or row.get("URL"), labels[label]


def saved_parts(report):
    for key, path in trainer.FILES.items():
        if trainer.digest(path) != report["input_sha256"][key]:
            raise ValueError(f"Training input changed: {path}. Supply --csv for a new evaluation.")
    frame, _ = trainer.collect((name, trainer.records(name)) for name in trainer.FILES)
    sampling = report.get("sampling")
    parts = trainer.partitions(
        frame, sample=sampling is not None, enhanced=bool(sampling and sampling.get("enhanced"))
    )
    test = parts["test"]
    if sampling and trainer.split_digest(test) != sampling["test_sha256"]:
        raise ValueError("Selected testing URLs differ from the saved holdout")
    if trainer.counts(test) != report["partitions"]["test"]:
        raise ValueError("The saved holdout cannot be reproduced")
    return parts


def validate(package, frame, errors=None):
    if frame.label.nunique() != 2:
        raise ValueError("Evaluation requires examples of both classes")
    if package.get("combination") in ("weighted", "stacking"):
        # Reuse batch scoring and cross-check against single-URL serving.
        analysis = trainer.evaluate(package, frame)
        if errors is not None:
            errors.update(analysis)
        return package["metrics"]

    def single(url):
        features = np.asarray([trainer.numeric(url)], dtype=float)
        return probability(package, features, url)[1]

    scores = np.fromiter(map(single, frame.url), dtype=float, count=len(frame))
    return trainer.measure(frame.label.to_numpy(), scores, package["malicious_threshold"])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--sha256", help="Trusted digest printed by training")
    parser.add_argument("--csv", type=Path, help="Independent labeled URL file")
    from datetime import date

    parser.add_argument(
        "--since", type=date.fromisoformat, help="Include external rows from YYYY-MM-DD (UTC)"
    )
    parser.add_argument(
        "--exclude-seen",
        action="store_true",
        help="Exclude external domains present in any of the four saved partitions",
    )
    args = parser.parse_args()
    if (args.since or args.exclude_seen) and not args.csv:
        parser.error("--since and --exclude-seen require --csv")
    expected = (args.sha256 or MODEL_SHA256).lower()
    if not re.fullmatch(r"[a-f0-9]{64}", expected):
        parser.error("Expected a full SHA-256 digest")
    path = trainer.OUT / MODEL_FILE
    candidates = sorted((trainer.OUT / "candidates").glob("*/" + MODEL_FILE))
    if args.sha256 is not None and expected != MODEL_SHA256:
        path = trainer.OUT / "candidates" / expected / MODEL_FILE
    elif not args.sha256 and not args.csv and candidates:
        if len(candidates) > 1:
            parser.error("Multiple training runs. Supply --sha256 to select one.")
        path = candidates[0]
        expected = path.parent.name
        if not re.fullmatch(r"[a-f0-9]{64}", expected):
            parser.error("Invalid candidate directory")
    print(f"Verifying {path.name} ...", flush=True)
    try:
        _, _, package = load_verified(path, expected)
    except (OSError, ValueError, KeyError) as error:
        parser.error(f"Cannot verify {path.name}: {error}")
    report = json.loads(path.with_suffix(".json").read_text(encoding="utf8"))
    if args.csv is None:
        print("Checksum verified. Rebuilding the saved test split ...", flush=True)
        frame = saved_parts(report)["test"]
    else:
        frame, audit = trainer.collect([("external", labeled_records(args.csv, args.since))])
        if args.exclude_seen:
            parts = saved_parts(report)
            seen = np.unique(np.concatenate([v.domain.to_numpy() for v in parts.values()]))
            overlap = np.isin(trainer.domain_ids(frame), seen)
            print("Excluded previously seen domain rows:", int(overlap.sum()))
            frame = frame.loc[~overlap].reset_index(drop=True)
            del parts
        if frame.label.nunique() != 2:
            parser.error("External filters must leave both benign and malicious examples")
    print(f"Scoring {len(frame):,} URLs ...", flush=True)
    errors = {}
    metrics = validate(package, frame, errors)
    if args.csv is None:
        for key, value in metrics.items():
            np.testing.assert_allclose(value, report["holdout"][key], rtol=0, atol=1e-7)
    print(
        json.dumps(
            dict(
                model=path.name,
                sha256=expected,
                rows=trainer.counts(frame),
                method=package.get("combination", "production"),
                threshold=package["malicious_threshold"],
                metrics=metrics,
                errors=errors,
            ),
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
