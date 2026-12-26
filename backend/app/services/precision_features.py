"""Shared, offline URL views for the V1.0 precision specialist."""

import re
from urllib.parse import urlsplit
from zlib import crc32
import numpy as np


def shape(url):
    """Keep feature order stable for the saved precision specialist."""
    p = urlsplit(url)
    host = (p.hostname or "").lower().rstrip(".")
    labels = host.split(".")
    path = p.path
    end = path.rsplit("/", 1)[-1]
    out = [
        int(host.startswith("www.")),
        int(url.endswith("/")),
        int(path == "/"),
        int(not path),
        int(host.startswith("m.")),
        len(labels[0]),
        len(labels[-2]) if len(labels) > 1 else 0,
        crc32(labels[-1].encode()) % 4096,
        crc32(end.rsplit(".", 1)[-1].encode()) % 512 if "." in end else 512,
        len(p.query.split("&")) if p.query else 0,
        len(re.findall(r"%[a-fA-F0-9]{2}", url)),
    ]
    for part in (host, labels[-2] if len(labels) > 1 else host, path.lower(), p.query.lower()):
        tokens = re.findall("[a-z]+", part)
        out.extend(
            [
                len(tokens),
                sum(ch in "aeiou" for ch in part) / max(1, len(part)),
                len(re.findall("[a-z][0-9]|[0-9][a-z]", part)),
                max(map(len, re.findall("[bcdfghjklmnpqrstvwxyz]+", part)), default=0),
                len(set(part)) / max(1, len(part)),
            ]
        )
    return out


def character_matrix(urls):
    from sklearn.feature_extraction.text import HashingVectorizer

    return HashingVectorizer(
        analyzer="char",
        ngram_range=(3, 5),
        n_features=2**21,
        dtype=np.float32,
        norm=None,
        binary=True,
        alternate_sign=False,
    ).transform(urls)


def statistics(matrix, table):
    """Summarize character scores per URL in mean, min, max, variance order."""
    row_starts = matrix.indptr[:-1]
    lengths = np.diff(matrix.indptr)
    if not lengths.all():
        raise ValueError("URL too short for character features")
    columns = []
    for values in table:
        scores = values[matrix.indices]
        mean = np.add.reduceat(scores, row_starts) / lengths
        variance = np.add.reduceat(scores * scores, row_starts) / lengths - mean * mean
        columns.extend(
            [
                mean,
                np.minimum.reduceat(scores, row_starts),
                np.maximum.reduceat(scores, row_starts),
                variance,
            ]
        )
    return np.column_stack(columns).astype(np.float32)


def specialist_input(package, numeric, urls):
    from .path_features import expand

    return np.column_stack(
        [
            expand(numeric, urls),
            np.asarray([shape(u) for u in urls], dtype=np.float32),
            statistics(character_matrix(urls), package["gram_table"]),
        ]
    )
