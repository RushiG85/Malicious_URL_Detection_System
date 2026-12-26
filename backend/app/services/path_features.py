"""Supplement the full models with real-path classifiers and source weighting."""

from urllib.parse import urlsplit
import re
import numpy as np


def path_features(url):
    p = urlsplit(url)
    host = p.hostname or ""
    labels = host.split(".")
    segments = p.path.strip("/").split("/")
    values = [
        int(p.scheme == "https"),
        len(labels[-1]),
        len(p.query),
        len(p.fragment),
        len(set(host)),
        len(set(p.path)),
        len(set(p.query)),
        len(segments),
        max(map(len, segments)),
        len(segments[-1]),
        len(p.path) / max(1, len(host)),
    ]
    for part in (host, ".".join(labels[:-1]), p.path, p.query, segments[-1]):
        letters = sum(c.isalpha() for c in part)
        digits = sum(c.isdigit() for c in part)
        values.extend(
            [
                letters,
                digits,
                len(part) - letters - digits,
                max(map(len, re.findall(r"[a-zA-Z]+", part)), default=0),
                max(map(len, re.findall(r"[0-9]+", part)), default=0),
                sum(c.isupper() for c in part),
                part.count("-"),
                part.count("_"),
                part.count("."),
                part.count("%"),
                part.count("="),
            ]
        )
    return values


def expand(x, urls):
    return np.column_stack([x, np.asarray([path_features(s) for s in urls], dtype=np.float32)])
