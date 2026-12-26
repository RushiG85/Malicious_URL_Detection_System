"""Load locally generated artifacts only. Hashes bind a release report to its model."""

import hashlib
import json
import logging
from pathlib import Path

import joblib
import numpy as np

from .url_features_v6 import FEATURE_NAMES

log = logging.getLogger(__name__)

MODEL_SHA256 = "05ff34c9b1a26f73348749f1ae58c77cc52c89e6512fcc41a0c4f5844a33fcf3"
MODEL_FILE = "url_model_v1_0.joblib"


def load_verified(path, expected):
    with path.open("rb") as stream:
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        if digest != expected:
            raise ValueError("Unapproved model hash")
        report = json.loads(path.with_suffix(".json").read_text(encoding="utf8"))
        if report["sha256"] != digest or report["version"] != "V1.0":
            raise ValueError("Model checksum or release mismatch")
        stream.seek(0)
        package = joblib.load(stream)
    if package["feature_names"] != FEATURE_NAMES or package["metrics"] != report["holdout"]:
        raise ValueError("Model schema or metrics mismatch")
    if (
        package["malicious_threshold"] != report["threshold"]
        or package["evaluation_counts"] != report["partitions"]
    ):
        raise ValueError("Model threshold or dataset counts mismatch")
    # Keep the original fitted binary immutable under its new release name.
    package["model_version"] = report["version"]
    names = {
        "forest": "RF",
        "extended": "LightGBM",
        "xgboost": "XGBoost",
        "text0": "hostname",
        "text1": "path and query",
        "text2": "full URL",
    }
    active = [
        names.get(k, k)
        for k, w in zip(package["estimators"], package["weights"])
        if w or "stack" in package
    ]
    if package.get("precision_weight", 0):
        active.append("precision specialist")
    package["model_type"] = " + ".join(active)
    # Per-request thread pools cost more than a single-row tree prediction.
    for estimator in package["estimators"].values():
        if hasattr(estimator, "n_jobs"):
            estimator.n_jobs = 1
    if "specialist" in package:
        package["specialist"].n_jobs = 1
    if "stack" in package:
        package["stack"].n_jobs = 1
    if report.get("partitions"):
        package["evaluation_counts"] = report["partitions"]
    from .model_service import probability

    _, score = probability(package, np.zeros((1, len(FEATURE_NAMES))), "https://example.org/")
    if not 0 <= score <= 1:
        raise ValueError("Invalid model output")
    return str(path), digest, package


def load_active(folder):
    path = Path(folder) / MODEL_FILE
    try:
        return load_verified(path, MODEL_SHA256)
    except Exception as error:
        log.error("Cannot load %s: %s", path.name, error)
        return str(path), "", {"model_type": "unavailable", "model_version": "unavailable"}
