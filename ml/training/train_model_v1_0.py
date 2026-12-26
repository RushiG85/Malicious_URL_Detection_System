"""Train a standalone V1.0 candidate on 800,000 URLs from five local sources.

From the project root:
    python -m ml.training.train_model_v1_0 --check-data
    python -m ml.training.train_model_v1_0

No live URL requests, synthetic rows, saved models or previous
feature caches. Only the second command fits models and writes a candidate pair.
The installed release and its checksum pin are never changed.
"""

import argparse
from collections import Counter
from concurrent.futures import ProcessPoolExecutor
import csv
import hashlib
import json
import os
import re
from pathlib import Path
import sys
from tempfile import TemporaryDirectory
from urllib.parse import urlsplit
from zlib import crc32

import numpy as np

ROOT = Path(__file__).resolve().parents[2]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from backend.app.services.model_service import probability, blend_stack, views
from backend.app.services.path_features import path_features
from backend.app.services.precision_features import shape, character_matrix, statistics
from backend.app.services.url_features_v6 import FEATURE_NAMES, extract_url_features

DATA = ROOT / "ml" / "dataset"
OUT = ROOT / "ml" / "saved_models"
FILES = {
    "original": DATA / "prepared/training_urls_v3.csv",
    "malicious_phish": DATA / "real_world/mixed/malicious_phish.csv",
    "phishing_site_urls": DATA / "real_world/mixed/phishing_site_urls.csv",
    "tranco": DATA / "real_world/benign/tranco.csv",
    "openphish": DATA / "real_world/malicious/openphish.txt",
}
SCHEMAS = {
    "original": ("url", "label", {"0": 0, "1": 1}),
    "malicious_phish": ("url", "type", {"benign": 0, "malware": 1, "phishing": 1, "defacement": 1}),
    "phishing_site_urls": ("URL", "Label", {"good": 0, "bad": 1}),
}
STEP = 10000  # Processing batch size only. The last partial batch is included.
WORKERS = min(4, os.cpu_count() or 1)
NUMERIC = len(FEATURE_NAMES)


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def records(name):
    with FILES[name].open(encoding="utf-8-sig", newline="") as stream:
        if name == "openphish":
            for line in stream:
                if line.strip() and not line.lstrip().startswith("#"):
                    yield line.strip(), 1
        elif name == "tranco":
            for rank, host in csv.reader(stream):
                if not rank.isdecimal():
                    raise ValueError("Expected headerless Tranco rank,domain rows")
                yield host, 0
        else:
            url_field, label_field, labels = SCHEMAS[name]
            reader = csv.DictReader(stream)
            if not {url_field, label_field}.issubset(reader.fieldnames or ()):
                raise ValueError(f"Invalid CSV header in {FILES[name]}")
            for row in reader:
                label = (row[label_field] or "").strip().lower()
                if label not in labels:
                    raise ValueError(f"Unrecognized label in {name}, row {reader.line_num}")
                yield row[url_field], labels[label], label


def clean_url(value):
    """Compare normalized authorities without lowercasing case-sensitive paths."""
    u = (value or "").strip()
    if not u or any(ch in u for ch in "\r\n\t\x00"):
        return None
    if u.startswith("//"):
        u = "https:" + u
    elif not u.lower().startswith(("http://", "https://")):
        if re.match(r"^[a-zA-Z][a-zA-Z0-9+.-]*://", u):
            return None
        u = "https://" + u
    try:
        p = urlsplit(u)
        host = p.hostname
        if not host or any(c.isspace() for c in host):
            return None
        if not host.isascii():
            import idna

            host = idna.encode(host, uts46=True).decode("ascii")
        authority = "[" + host + "]" if ":" in host else host
        if p.port is not None and p.port != (443 if p.scheme == "https" else 80):
            authority += f":{p.port}"
        user, sep, _ = p.netloc.rpartition("@")
        return p._replace(netloc=user + sep + authority, path=p.path or "/").geturl()
    except ValueError:
        return None


def collect(sources):
    import pandas as pd

    # Keep one representative. A conflict stays excluded even if seen again.
    unique = {}
    audit = {}
    for name, rows in sources:
        stats = Counter()
        for value, label, *extra in rows:
            kind = extra[0] if extra else str(label)
            stats["read"] += 1
            url = clean_url(value)
            if url is None:
                stats["invalid"] += 1
            elif url not in unique:
                unique[url] = (label, name, kind)
            elif unique[url] is not None and unique[url][0] == label:
                stats["duplicates"] += 1
            else:
                if unique[url] is not None:
                    stats["conflicting_keys"] += 1
                unique[url] = None
        if not stats["read"]:
            raise ValueError(f"Empty input: {name}")
        audit[name] = dict(stats)
        print(name, audit[name], flush=True)
    urls = [u for u, info in unique.items() if info is not None]
    labels = np.fromiter((unique[u][0] for u in urls), dtype=np.int8, count=len(urls))
    return pd.DataFrame(
        {
            "url": urls,
            "label": labels,
            "source": pd.Categorical([unique[u][1] for u in urls]),
            "kind": pd.Categorical([unique[u][2] for u in urls]),
        }
    ), audit


def counts(frame):
    positive = int(frame.label.sum())
    return {"total": len(frame), "benign": len(frame) - positive, "malicious": positive}


def domain_ids(frame):
    import tldextract

    suffix = tldextract.TLDExtract(suffix_list_urls=(), cache_dir=None)

    def group(url):
        host = urlsplit(url).hostname.rstrip(".")
        domain = suffix(host).top_domain_under_public_suffix or host
        return crc32(domain.encode())

    return np.fromiter(map(group, frame.url), dtype=np.uint32, count=len(frame))


SEED = 84
SPLITS = {
    "train": (400000, 240000),
    "calibrate": (12500, 7500),
    "tune": (12500, 7500),
    "test": (75000, 45000),
}
# Relative source preferences. Unfilled quotas go to sources with spare capacity.
PREFERENCES = (
    {"original": 250000, "tranco": 100000, "malicious_phish": 120000, "phishing_site_urls": 30000},
    {"original": 90000, "malicious_phish": 160000, "phishing_site_urls": 49999, "openphish": 1},
)


def allocate(capacity, weights, target):
    """Largest remainder apportionment, with floors for small represented sources."""
    if sum(capacity.values()) < target:
        raise ValueError(f"Need {target} unique URLs, found {sum(capacity.values())}")
    take = {k: int(target >= len(capacity)) for k in capacity}
    remaining = target - sum(take.values())
    while remaining:
        active = [k for k in take if take[k] < capacity[k]]
        total = sum(weights[k] for k in active)
        shares = {k: divmod(remaining * weights[k], total) for k in active}
        for k in active:
            n = min(capacity[k] - take[k], shares[k][0])
            take[k] += n
            remaining -= n
        for k in sorted(active, key=lambda k: (-shares[k][1], k)):
            if remaining and take[k] < capacity[k]:
                take[k] += 1
                remaining -= 1
    return take


def sample_class(pool, label, target, rng, training, enhanced):
    # Stratify by file, then preserve the original attack subtypes within a file.
    groups = pool.groupby("source", observed=True, sort=True)
    quotas = allocate(groups.size().to_dict(), PREFERENCES[label], target)
    selected = []
    for source, subset in groups:
        kinds = subset.groupby("kind", observed=True, sort=True)
        capacities = kinds.size().to_dict()
        per_kind = allocate(capacities, capacities, quotas[source])
        for kind, candidates in kinds:
            n = per_kind[kind]
            if n == len(candidates):
                selected.append(candidates.index.to_numpy())
                continue
            priority = rng.random(len(candidates))
            if training and label == 0:
                # Prefer difficult negatives only in training, never bias the holdout.
                difficult = candidates.url.str.contains(
                    r"login|sign[-_]?in|verify|account|payment|password|checkout",
                    case=False,
                    regex=True,
                ).to_numpy(dtype=bool)
                priority[difficult] *= 0.25
            if training and enhanced:
                # Favor real, challenging rows without changing any source quota or RNG draw.
                pattern = (
                    r"oauth|signin|session|billing|banking|authorize|checkout|recover"
                    if label == 0
                    else r"^https?://[a-z0-9.-]+(?:/[^/?]{0,12})?/?$"
                )
                hard = candidates.url.str.contains(pattern, case=False, regex=True).to_numpy(bool)
                priority[hard] *= 0.5
            order = np.argsort(priority, kind="stable")
            # Take a first URL from each domain before returning for its next URL.
            ranked = candidates.iloc[order]
            depth = ranked.groupby("domain", sort=False).cumcount().to_numpy()
            selected.append(ranked.index.to_numpy()[np.argsort(depth, kind="stable")[:n]])
    return np.concatenate(selected)


def domain_buckets(keys, labels):
    # Pick a deterministic rotation of the domain hash with sufficient examples
    # of each class in every partition. No scores or learned features are used.
    bins = keys % 1000
    totals = np.bincount(labels.astype(np.int64) * 1000 + bins, minlength=2000).reshape(2, 1000)
    needs = np.array(list(SPLITS.values()))
    if np.any(totals.sum(axis=1) < needs.sum(axis=0)):
        raise ValueError(f"Insufficient unique rows by class: {totals.sum(axis=1)}")
    for offset in np.random.default_rng(SEED).permutation(1000):
        shifted = np.roll(totals, int(offset), axis=1)
        available = np.add.reduceat(shifted, [0, 800, 825, 850], axis=1).T
        if np.all(available >= needs):
            return (bins + int(offset)) % 1000
    raise ValueError("Unable to satisfy the split quotas with disjoint registered domains")


def split_digest(frame):
    h = hashlib.sha256()
    for url, label in zip(frame.url, frame.label):
        h.update(bytes([label]) + url.encode("utf8") + b"\n")
    return h.hexdigest()


def partitions(frame, *, sample=True, enhanced=True):
    keys = domain_ids(frame)
    bucket = domain_buckets(keys, frame.label.to_numpy()) if sample else keys % 1000
    rng = np.random.default_rng(SEED)
    sections = {}
    for name, low, high in [
        ("train", 0, 800),
        ("calibrate", 800, 825),
        ("tune", 825, 850),
        ("test", 850, 1000),
    ]:
        mask = (bucket >= low) & (bucket < high)
        split = frame.loc[mask].copy()
        split["domain"] = keys[mask]
        if sample:
            chosen = [
                sample_class(
                    split[split.label == label], label, target, rng, name == "train", enhanced
                )
                for label, target in enumerate(SPLITS[name])
            ]
            split = split.loc[rng.permutation(np.concatenate(chosen))]
            if tuple(np.bincount(split.label, minlength=2)) != SPLITS[name]:
                raise RuntimeError(f"Invalid class balance for {name}")
        if split.label.nunique() != 2:
            raise ValueError(f"{name} needs both benign and malicious examples")
        if name == "train":
            from sklearn.model_selection import GroupKFold

            folds = np.full(len(split), -1, dtype=np.int8)
            for fold, (_, held) in enumerate(GroupKFold(3).split(split, groups=split.domain)):
                folds[held] = fold
            split["fold"] = folds
            for fold in range(3):
                if split.loc[split.fold == fold, "label"].nunique() != 2:
                    raise ValueError("Need both labels in each training fold")
        sections[name] = split.reset_index(drop=True)
        print(name, counts(split), flush=True)
    import pandas as pd

    combined = pd.concat(sections.values(), ignore_index=True)
    if combined.url.duplicated().any():
        raise RuntimeError("Duplicate selected URL")
    if combined.domain.nunique() != sum(s.domain.nunique() for s in sections.values()):
        raise RuntimeError("Registered domain overlap")
    print("Selected:", counts(combined), flush=True)
    print(pd.crosstab(combined.source, combined.label), flush=True)
    return sections


def numeric(url):
    p = urlsplit(url)
    f = extract_url_features(url)
    f.update(
        has_at_symbol=int("@" in p.netloc),
        has_javascript=int(p.scheme == "javascript"),
        has_data_scheme=int(p.scheme == "data"),
    )
    return [float(f.get(k, 0) or 0) for k in FEATURE_NAMES]


def features(urls):
    result = np.asarray([numeric(u) + path_features(u) + shape(u) for u in urls], dtype=np.float32)
    if result.shape[1] != 139 or not np.isfinite(result).all():
        raise ValueError("Unexpected V1.0 feature schema or non-finite feature")
    return result


def vectorizer(name):
    from sklearn.feature_extraction.text import HashingVectorizer

    return HashingVectorizer(
        analyzer="char",
        ngram_range=(3, 5) if name == "text2" else (2, 5),
        n_features=2**21 if name == "text2" else 2**19,
        binary=True,
        alternate_sign=False,
        dtype=np.float32,
    )


def training_batch(args):
    from scipy.sparse import save_npz

    file, urls = args
    host, path, _ = zip(*(views(url) for url in urls))
    for name, values in (("text0", host), ("text1", path)):
        save_npz(
            file.with_name(name + file.name), vectorizer(name).transform(values), compressed=False
        )
    # A binary, unnormalized matrix also supplies the specialist statistics.
    save_npz(file, character_matrix(urls), compressed=False)
    return features(urls)


def table(hist):
    good, bad = hist.astype(np.float32)
    return np.stack([np.log((bad + 4) / (good + 4)), np.log1p(good + bad)])


def prepare(frame, temp):
    from scipy.sparse import load_npz

    y = frame.label.to_numpy(dtype=np.int8)
    starts = range(0, len(y), STEP)
    # Keep the dense array in memory so Ctrl+C cannot leave inputs.npy locked on Windows.
    x = np.empty((len(y), 147), dtype=np.float32)
    folds = frame.fold.to_numpy(dtype=np.int8)
    hist = np.zeros((3, 2, 2**21), dtype=np.int32)

    def file(i):
        return temp / f"{i}.npz"

    tasks = ((file(i), frame.url.iloc[i : i + STEP].tolist()) for i in starts)
    with ProcessPoolExecutor(max_workers=WORKERS) as pool:
        for i, block in zip(starts, pool.map(training_batch, tasks)):
            sl = slice(i, i + STEP)
            x[sl, :139] = block
            m = load_npz(file(i))
            ids = np.repeat(2 * folds[sl] + y[sl], np.diff(m.indptr))
            np.add.at(hist.reshape(6, -1), (ids, m.indices), 1)
            if i % 100000 == 0:
                print("Extracted", i + len(block), flush=True)
    # A URL's character statistics exclude labels from its whole domain fold.
    totals = hist.sum(0)
    held = [table(totals - h) for h in hist]
    for i in starts:
        sl = slice(i, i + STEP)
        matrix = load_npz(file(i))
        for fold in range(3):
            mask = folds[sl] == fold
            if mask.any():
                x[sl, -8:][mask] = statistics(matrix[mask], held[fold])
    return x, y, folds, table(totals)


def fit_text(name, temp, y, keep):
    """Train only on the requested folds, reusing unsupervised sparse features."""
    from scipy.sparse import load_npz
    from sklearn.linear_model import SGDClassifier
    from sklearn.pipeline import make_pipeline
    from sklearn.preprocessing import normalize

    rng = np.random.default_rng(84)
    clf = SGDClassifier(loss="log_loss", alpha=1e-7, average=True, random_state=84)
    prefix = "" if name == "text2" else name
    for _ in range(5):
        for i in rng.permutation(np.arange(0, len(y), STEP)):
            sl = slice(i, i + STEP)
            mask = keep[sl]
            if mask.any():
                matrix = load_npz(temp / f"{prefix}{i}.npz")[mask]
                if not prefix:
                    matrix = normalize(matrix, copy=False)
                clf.partial_fit(matrix, y[sl][mask], classes=[0, 1])
    # Serving uses only the averaged coefficients. Remove redundant SGD
    # optimization buffers and keep sparse coefficients when this saves space.
    model = make_pipeline(vectorizer(name), clf)
    probes = ["example.org", "/account?view=settings", "https://example.net/help", "/"]
    expected = model.predict_proba(probes)
    for attr in ("_standard_coef", "_average_coef", "_standard_intercept", "_average_intercept"):
        vars(clf).pop(attr, None)
    if np.count_nonzero(clf.coef_) < clf.coef_.size // 3:
        clf.sparsify()
    np.testing.assert_allclose(model.predict_proba(probes), expected, atol=1e-6, rtol=0)
    return model


# The stacked fallback for bare domains uses the final two columns.
BASES = ("forest", "xgboost", "text0", "text1", "extended", "text2")


def tree(name):
    from lightgbm import LGBMClassifier
    from sklearn.ensemble import RandomForestClassifier
    from xgboost import XGBClassifier

    if name == "forest":
        return RandomForestClassifier(
            n_estimators=500,
            min_samples_leaf=2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            random_state=42,
            n_jobs=WORKERS,
        )
    if name == "xgboost":
        return XGBClassifier(
            objective="binary:logistic",
            eval_metric="logloss",
            tree_method="hist",
            n_estimators=400,
            learning_rate=0.07,
            max_depth=7,
            max_bin=128,
            subsample=0.9,
            colsample_bytree=0.85,
            reg_lambda=5,
            random_state=84,
            n_jobs=WORKERS,
        )
    if name != "extended":
        raise KeyError(name)
    return LGBMClassifier(
        n_estimators=400,
        num_leaves=63,
        learning_rate=0.07,
        random_state=84,
        n_jobs=WORKERS,
        verbosity=-1,
        force_col_wise=True,
        max_bin=127,
    )


def tune_trees(x, y, domains, keep):
    """Nested group validation uses only the current training fold's rows."""
    from sklearn.model_selection import GroupKFold
    from sklearn.metrics import log_loss

    indices = np.flatnonzero(keep)
    idx = np.random.default_rng(SEED).choice(indices, min(24000, len(indices)), replace=False)
    splits = list(GroupKFold(3).split(idx, groups=domains[idx]))
    options = {
        "forest": ({}, {"min_samples_leaf": 3, "max_features": 0.35}),
        "xgboost": ({}, {"max_depth": 6, "min_child_weight": 4, "reg_lambda": 8}),
        "extended": ({}, {"num_leaves": 47, "min_child_samples": 35, "reg_lambda": 4}),
    }
    chosen = {}
    for name, choices in options.items():
        width = 108 if name == "extended" else NUMERIC
        losses = []
        for params in choices:
            loss = 0.0
            for train, valid in splits:
                tr, va = idx[train], idx[valid]
                model = tree(name).set_params(**params, n_estimators=60)
                model.fit(x[tr, :width], y[tr])
                pred = model.predict_proba(x[va, :width])[:, 1]
                loss += log_loss(y[va], pred, labels=[0, 1], normalize=False)
            losses.append(float(loss / len(idx)))
        chosen[name] = choices[int(np.argmin(losses))]
        print("GroupKFold", name, "log losses", losses, "selected", chosen[name], flush=True)
    return chosen


def base_model(name, x, y, keep, temp, params):
    if name.startswith("text"):
        return fit_text(name, temp, y, keep)
    width = 108 if name == "extended" else NUMERIC
    return tree(name).set_params(**params[name]).fit(x[keep, :width], y[keep])


def base_score(name, model, block, urls):
    if name.startswith("text"):
        view = int(name[-1])
        inputs = urls if view == 2 else [views(url)[view] for url in urls]
    else:
        inputs = block[:, : 108 if name == "extended" else NUMERIC]
    return model.predict_proba(inputs)[:, 1]


def out_of_fold(x, y, folds, urls, temp, domains):
    """Each prediction comes from a model that excluded that entire domain fold."""
    result = np.full((len(y), len(BASES)), np.nan)
    for fold in range(3):
        keep = folds != fold
        held = np.flatnonzero(~keep)
        print("Tuning outer fold", fold + 1, flush=True)
        params = tune_trees(x, y, domains, keep)
        for col, name in enumerate(BASES):
            model = base_model(name, x, y, keep, temp, params)
            for i in range(0, len(held), STEP):
                idx = held[i : i + STEP]
                result[idx, col] = base_score(name, model, x[idx], urls.iloc[idx].tolist())
            del model
            print("Out-of-fold", fold + 1, name, len(held), flush=True)
    if not np.isfinite(result).all():
        raise ValueError("Missing or invalid out-of-fold predictions")
    return result


def fit(frame, temp):
    from lightgbm import LGBMClassifier

    x, y, folds, grams = prepare(frame, temp)
    domains = frame.domain.to_numpy()
    oof = out_of_fold(x, y, folds, frame.url, temp, domains)
    stack = LGBMClassifier(
        n_estimators=120,
        learning_rate=0.05,
        num_leaves=9,
        min_child_samples=100,
        reg_lambda=5,
        random_state=84,
        n_jobs=WORKERS,
        verbosity=-1,
    )
    stack.fit(oof, y)
    # Use held-out errors for weighting. The specialist is blended after stacking.
    from scipy.optimize import minimize

    # Constrained Brier minimization on domain-held-out base predictions.
    uniform = np.full(len(BASES), 1 / len(BASES))
    gram = oof.T @ oof / len(y)
    cross = oof.T @ y / len(y)
    optimum = minimize(
        lambda w: w @ gram @ w - 2 * w @ cross,
        uniform,
        method="SLSQP",
        bounds=[(0.0, 1.0)] * len(BASES),
        constraints={"type": "eq", "fun": lambda w: w.sum() - 1},
        options={"ftol": 1e-10},
    )
    learned = optimum.x if optimum.success else uniform
    learned = np.where(learned < 1e-7, 0.0, learned)
    learned /= learned.sum()
    risk = oof @ learned
    weights = np.where(y == 0, 1 + 2.5 * risk**2, 1 + 1.8 * (1 - risk) ** 2)
    specialist = LGBMClassifier(
        n_estimators=620,
        num_leaves=95,
        min_child_samples=25,
        learning_rate=0.065,
        n_jobs=WORKERS,
        random_state=84,
        verbosity=-1,
        force_col_wise=True,
        max_bin=127,
        reg_lambda=5,
        colsample_bytree=0.85,
    )
    specialist.fit(x, y, sample_weight=weights, categorical_feature=[115, 116])
    params = tune_trees(x, y, domains, np.ones(len(y), dtype=bool))
    estimators = {}
    for name in BASES:
        print("Refitting on all training domains:", name, flush=True)
        estimators[name] = base_model(name, x, y, np.ones(len(y), dtype=bool), temp, params)
    return dict(
        model_version="V1.0",
        model_type="V1.0 RF + XGBoost + LightGBM + character",
        feature_names=FEATURE_NAMES,
        estimators=estimators,
        gram_table=grams,
        specialist=specialist,
        stack=stack,
        oof_folds=3,
        training_info={"oof_weights": learned.tolist(), "tree_parameters": params},
    )


def components(package, frame):
    blocks = []

    def batches():
        for i in range(0, len(frame), STEP):
            yield frame.url.iloc[i : i + STEP].tolist()

    with ProcessPoolExecutor(max_workers=WORKERS) as pool:
        for urls, block in zip(batches(), pool.map(features, batches())):
            grams = statistics(character_matrix(urls), package["gram_table"])
            blocks.append(
                np.column_stack(
                    [
                        *(
                            base_score(name, package["estimators"][name], block, urls)
                            for name in package["estimators"]
                        ),
                        package["specialist"].predict_proba(np.column_stack([block, grams]))[:, 1],
                    ]
                )
            )
    return np.vstack(blocks)


def measure(y, p, threshold):
    from sklearn.metrics import brier_score_loss, confusion_matrix, roc_auc_score

    tn, fp, fn, tp = map(int, confusion_matrix(y, p >= threshold, labels=[0, 1]).ravel())
    return dict(
        accuracy=(tp + tn) / len(y),
        precision=tp / max(1, tp + fp),
        recall=tp / (tp + fn),
        f1=2 * tp / max(1, 2 * tp + fp + fn),
        false_positive_rate=fp / (fp + tn),
        roc_auc=float(roc_auc_score(y, p)),
        brier=float(brier_score_loss(y, p)),
        confusion_matrix=[[tn, fp], [fn, tp]],
    )


def blend(package, scores, urls):
    matrix = scores[:, :-1]
    if "stack" in package:
        base = blend_stack(package, matrix, urls)
    else:
        raw = matrix @ package["weights"]
        base = package["calibration"].predict_proba(raw[:, None])[:, 1]
    w = package["precision_weight"]
    p = (1 - w) * base + w * scores[:, -1]
    if "final_calibration" in package:
        p = package["final_calibration"].predict(p)
    return p


def no_regression(reference, candidate):
    return (
        all(candidate[k] >= reference[k] for k in ("accuracy", "precision", "recall", "f1"))
        and candidate["false_positive_rate"] <= reference["false_positive_rate"]
    )


def search(y, base, specialist, reference):
    """Prefer no extra misses or false positives, then F1 and fewer alarms."""
    best = None
    for pct in range(5, 96, 5):
        w = pct / 100
        p = (1 - w) * base + w * specialist
        positive, negative = np.sort(p[y == 1]), np.sort(p[y == 0])
        loss = float(np.mean((p - y) ** 2))
        for tick in range(25, 81):
            t = tick / 100
            fn = int(positive.searchsorted(t))
            fp = len(negative) - int(negative.searchsorted(t))
            tp = len(positive) - fn
            cm = reference["confusion_matrix"]
            rank = (
                fp <= cm[0][1] and fn <= cm[1][0],
                2 * tp / (2 * tp + fp + fn),
                -fp,
                -fn,
                -loss,
                -abs(t - 0.4),
            )
            if best is None or rank > best[0]:
                best = rank, w, t
    return best


def tune(package, calibration, tuning):
    from sklearn.linear_model import LogisticRegression

    cal = components(package, calibration)
    val = components(package, tuning)
    y = tuning.label.to_numpy()
    urls = tuning.url.tolist()
    forest = measure(y, val[:, 0], 0.5)
    stack = package.pop("stack")
    best = None
    options = [[1 - t, 0, 0, 0, 0, t] for t in (0.15, 0.30, 0.45, 0.60, 0.75, 0.90)]
    options += [
        [1 / 6] * 6,
        [0.2, 0.3, 0, 0, 0.3, 0.2],
        [0.15, 0.15, 0, 0, 0.25, 0.45],
        [0.25, 0.1, 0.15, 0.10, 0.10, 0.30],
        package["training_info"]["oof_weights"],
    ]
    for weights in map(np.asarray, options):
        mapping = LogisticRegression(C=10, max_iter=500)
        mapping.fit((cal[:, :-1] @ weights)[:, None], calibration.label)
        base = mapping.predict_proba((val[:, :-1] @ weights)[:, None])[:, 1]
        rank, w, threshold = search(y, base, val[:, -1], forest)
        if best is None or rank > best:
            best = rank
            package.update(
                weights=weights,
                calibration=mapping,
                precision_weight=w,
                malicious_threshold=threshold,
            )
    weighted = measure(y, blend(package, val, urls), package["malicious_threshold"])
    mapping = LogisticRegression(C=10, max_iter=500)
    margins = stack.predict(cal[:, :-1], raw_score=True)
    mapping.fit(margins[:, None], calibration.label)
    stacked = dict(
        package, stack=stack, calibration=mapping, base_calibration=package["calibration"]
    )
    best = None
    for path_weight in (0.25, 0.50, 0.75, 1.0):
        base = blend_stack(stacked, val[:, :-1], urls, path_weight)
        rank, w, threshold = search(y, base, val[:, -1], weighted)
        if best is None or rank > best:
            best = rank
            stacked.update(
                path_weight=path_weight, precision_weight=w, malicious_threshold=threshold
            )
    metrics = measure(y, blend(stacked, val, urls), stacked["malicious_threshold"])
    use_stack = no_regression(weighted, metrics) and (
        metrics["f1"] > weighted["f1"] or metrics["brier"] < weighted["brier"]
    )
    if use_stack:
        package.update(stacked)
    package["combination"] = "stacking" if use_stack else "weighted"
    # Fit optional final calibration on calibration labels only. Preserve
    # the decision boundary and require better Brier loss on the tuning set.
    from sklearn.isotonic import IsotonicRegression

    raw = blend(package, cal, calibration.url.tolist())
    iso = IsotonicRegression(out_of_bounds="clip").fit(raw, calibration.label)
    raw_threshold = package["malicious_threshold"]
    adjusted = float(iso.predict([raw_threshold])[0])
    before = metrics if use_stack else weighted
    after = measure(y, iso.predict(blend(package, val, urls)), adjusted)
    if (
        0 < adjusted < 1
        and after["brier"] < before["brier"]
        and no_regression(before, after)
        and after["roc_auc"] >= before["roc_auc"]
    ):
        package.update(final_calibration=iso, malicious_threshold=adjusted)
    # A stack requires all columns, even when its linear prior has zero weights.
    if not use_stack:
        active = np.flatnonzero(package["weights"] > 0)
        compact = val[:, [*active, val.shape[1] - 1]]
        reduced = dict(package, weights=package["weights"][active])
        full = blend(package, val, urls)
        trial = blend(reduced, compact, urls)
        if np.allclose(full, trial, rtol=0, atol=1e-12) and np.array_equal(
            full >= package["malicious_threshold"], trial >= package["malicious_threshold"]
        ):
            package["estimators"] = {BASES[i]: package["estimators"][BASES[i]] for i in active}
            package["weights"] = reduced["weights"]
    return dict(
        forest=forest,
        weighted=weighted,
        stacking=metrics,
        selected=package["combination"],
        final_calibration="isotonic" if "final_calibration" in package else "identity",
        isotonic_trial=after,
    )


def evaluate(package, test):
    scores = components(package, test)
    p = blend(package, scores, test.url.tolist())
    if not np.isfinite(p).all() or np.any((p < 0) | (p > 1)):
        raise ValueError("Invalid probability")
    # Check the serving path, including the serialized text vectorizer and specialist.
    for estimator in [*package["estimators"].values(), package["specialist"]]:
        if hasattr(estimator, "n_jobs"):
            estimator.n_jobs = 1
    for i in np.linspace(0, len(test) - 1, min(20, len(test)), dtype=int):
        url = test.url.iloc[i]
        _, actual = probability(package, np.asarray([numeric(url)], dtype=np.float32), url)
        if not np.isclose(actual, p[i], atol=1e-6):
            raise RuntimeError("Serving and batch probabilities disagree")
    y = test.label.to_numpy()
    package["metrics"] = measure(y, p, package["malicious_threshold"])
    predicted = p >= package["malicious_threshold"]

    def errors(mask):
        return dict(
            rows=int(mask.sum()),
            false_positives=int((mask & predicted & (y == 0)).sum()),
            false_negatives=int((mask & ~predicted & (y == 1)).sum()),
        )

    analysis = {
        "by_source": {str(k): errors((test.source == k).to_numpy()) for k in test.source.unique()}
    }
    analysis["account_paths"] = errors(
        test.url.str.contains(
            r"login|sign[-_]?in|payment|verify|account|checkout|oauth", case=False
        ).to_numpy(bool)
    )
    return analysis


def export(package, report):
    import joblib
    from backend.app.services.model_registry import load_verified

    OUT.mkdir(parents=True, exist_ok=True)
    # Separate, content-addressed candidates. A training run cannot change the active pin.
    with TemporaryDirectory(dir=OUT) as folder:
        model = Path(folder) / "candidate.joblib"
        joblib.dump(package, model, compress=("zlib", 6))
        report["bytes"] = model.stat().st_size
        report["sha256"] = digest(model)
        metadata = model.with_suffix(".json")
        metadata.write_text(json.dumps(report, indent=2, allow_nan=False), encoding="utf8")
        load_verified(model, report["sha256"])
        target = OUT / "candidates" / report["sha256"] / "url_model_v1_0.joblib"
        target.parent.mkdir(parents=True, exist_ok=True)
        metadata.replace(target.with_suffix(".json"))
        model.replace(target)
    print("Candidate and report:", target, target.with_suffix(".json"))
    print("Saved bytes:", report["bytes"])
    print("python ml/training/validate_model_v1_0.py")
    print(
        "For multiple candidates: python -m ml.training.validate_model_v1_0 --sha256",
        report["sha256"],
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--check-data",
        action="store_true",
        help="Read and split every source without training or writing artifacts",
    )
    args = parser.parse_args()
    data, audit = collect((name, records(name)) for name in FILES)
    print("All usable URLs:", counts(data), flush=True)
    parts = partitions(data)
    del data
    if args.check_data:
        print("Test split SHA-256:", split_digest(parts["test"]))
        return

    import sklearn

    report = dict(
        version="V1.0",
        sources=audit,
        sampling={
            "enhanced": True,
            "seed": SEED,
            "test_sha256": split_digest(parts["test"]),
            "source_counts": {k: v.source.value_counts().to_dict() for k, v in parts.items()},
        },
        input_sha256={k: digest(p) for k, p in FILES.items()},
        partitions={k: counts(v) for k, v in parts.items()},
    )
    with TemporaryDirectory(prefix="url-training-") as folder:
        package = fit(parts.pop("train"), Path(folder))
    package.update(sklearn_version=sklearn.__version__, evaluation_counts=report["partitions"])
    report["validation"] = tune(package, parts.pop("calibrate"), parts.pop("tune"))
    report["training"] = package.pop("training_info")
    report["estimators"] = list(package["estimators"])
    report["errors"] = evaluate(package, parts.pop("test"))
    report.update(
        holdout=package["metrics"],
        weights=package["weights"].tolist(),
        specialist_weight=package["precision_weight"],
        threshold=package["malicious_threshold"],
    )
    print(json.dumps(report, indent=2, allow_nan=False))
    export(package, report)


if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\nTraining stopped. The next run will start from the beginning.", flush=True)
        raise SystemExit(130)
