"""Shared URL views and probability fusion. No network requests."""

from urllib.parse import urlsplit

import numpy as np


def views(url):
    """Return host, path with query, and full URL in training feature order."""
    parsed = urlsplit(url)
    return parsed.hostname or "", parsed.path + "?" + parsed.query, url


def scores(package, numeric, texts):
    columns = []
    expanded = None
    for key, model in package["estimators"].items():
        if key in ("extended", "hard83"):
            from .path_features import expand

            if expanded is None:
                expanded = expand(numeric, texts[2])
            data = expanded
        elif key in ("natural", "wide83"):
            data = texts[2]
        else:
            data = texts[int(key[-1])] if key.startswith("text") else numeric
        columns.append(model.predict_proba(data)[:, 1])
    return np.column_stack(columns)


def probability(package, numeric, url, details=False):
    """Return the base and final probabilities, optionally with per-model scores."""
    matrix = scores(package, numeric, [[s] for s in views(url)])
    if "stack" in package:
        raw = package["stack"].predict_proba(matrix)[:, 1]
        result = blend_stack(package, matrix, [url])
    else:
        raw = matrix @ package["weights"]
        calibration = package.get("calibration")
        result = calibration.predict_proba(raw[:, None])[:, 1] if calibration else raw
    if "specialist" in package:
        from .precision_features import specialist_input

        specialist = package["specialist"]
        features = specialist_input(package, numeric, [url])
        score = specialist.predict_proba(features)[:, 1]
        weight = package["precision_weight"]
        result = (1 - weight) * result + weight * score
    if "final_calibration" in package:
        result = package["final_calibration"].predict(result)
    output = float(raw[0]), float(result[0])
    if details:
        return (*output, dict(zip(package["estimators"], matrix[0].tolist())))
    return output


def blend_stack(package, matrix, urls, path_weight=None):
    """Use the weighted calibration as a prior. Limit the influence of path-based
    stacking when a URL carries no path or query information."""
    from scipy.special import expit, logit

    prior = package["base_calibration"].decision_function((matrix @ package["weights"])[:, None])
    margin = package["stack"].predict(matrix, raw_score=True)
    correction = package["calibration"].decision_function(margin[:, None])
    bare = np.fromiter(
        (p.path in ("", "/") and not p.query and not p.fragment for p in map(urlsplit, urls)),
        dtype=bool,
        count=len(matrix),
    )
    bare_scores = matrix[bare, -2:].mean(axis=1)
    correction[bare] = logit(np.clip(bare_scores, 0.001, 0.999))
    correction[bare] = np.clip(correction[bare], -3, 3)
    if path_weight is None:
        path_weight = package["path_weight"]
    blend = np.where(bare, 0.45, path_weight)
    return expit((1 - blend) * prior + blend * correction)
