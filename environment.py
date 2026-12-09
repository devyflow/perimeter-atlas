"""Synthetic training and cross-validation for environment classification."""

import math
import random
import re
from collections import Counter
from functools import lru_cache


ENVIRONMENTS = ("Production", "UAT", "QA", "Development", "Testing", "Sandbox")
UNKNOWN = "Unclassified"
THRESHOLD = .33
SEED = 4226
FOLDS = 5
CUES = {
    "Production": ("prod", "production", "live", "customer", "public"),
    "UAT": ("uat", "acceptance", "staging", "stg", "stage", "preview", "preprod", "pre"),
    "QA": ("qa", "quality", "verification", "regression"),
    "Development": ("dev", "development", "developer", "feature", "branch"),
    "Testing": ("test", "testing", "integration", "smoke", "runner", "int", "nonprod"),
    "Sandbox": ("sandbox", "lab", "playground", "trial", "demo"),
}
WORD = re.compile(r"[a-z]+")
PREPROD = re.compile(r"\bpre[- ]prod(?:uction)?\b", re.I)
CUE_WORDS = frozenset(word for cues in CUES.values() for word in cues)
EXACT_HOST_CUES = {
    "prod": "Production", "production": "Production", "uat": "UAT", "staging": "UAT", "stg": "UAT", "preprod": "UAT",
    "qa": "QA", "dev": "Development", "development": "Development", "test": "Testing", "testing": "Testing", "sandbox": "Sandbox",
}
EXACT_HOST_CONFIDENCE = .75
HINTS = {"staging_tls": "Let's Encrypt staging issuer", "noindex_header": "X-Robots-Tag noindex", "basic_auth": "HTTP Basic authentication"}


def _features(name, context):
    hostname = set(WORD.findall(PREPROD.sub("preprod", name.casefold())))
    title = set(WORD.findall(context.get("page_title", "").casefold()))
    words = hostname | title
    metadata_cues = int(bool(title & CUE_WORDS))
    issuer = context.get("issuer", "").casefold().replace("’", "'")
    if "staging" in issuer and ("let's encrypt" in issuer or "letsencrypt" in issuer):
        words.add("staging_tls")
        metadata_cues += 1
    header_cue = False
    if re.search(r"\bnoindex\b", context.get("x_robots_tag", ""), re.I):
        words.add("noindex_header")
        header_cue = True
    if context.get("basic_auth") is True:
        words.add("basic_auth")
        header_cue = True
    corroborated = bool(hostname & CUE_WORDS) or metadata_cues + int(header_cue) >= 2
    return words, corroborated, hostname


def _synthetic_rows():
    rng = random.Random(SEED)
    services = ("ledger", "accounts", "billing", "portal", "catalog", "router", "cart", "registry", "console", "docs")
    examples = []
    for label, cues in CUES.items():
        for index in range(65):
            name = rng.choice(services) + str(rng.randrange(10, 99))
            context = {}
            if rng.random() < .73:
                name = rng.choice(cues) + "-" + name
            if rng.random() < .61:
                context["page_title"] = f"{rng.choice(services)} {rng.choice(cues)} portal"
            if rng.random() < .19:
                other = rng.choice([env for env in ENVIRONMENTS if env != label])
                name += "-" + rng.choice(CUES[other])
            if rng.random() < (.07 if label == "Production" else .29):
                context[rng.choice(("x_robots_tag", "basic_auth"))] = "noindex"
                if "basic_auth" in context:
                    context["basic_auth"] = True
            if rng.random() < (.43 if label == "UAT" else .04):
                context["issuer"] = "(STAGING) Let's Encrypt"
            examples.append((index % FOLDS, label, _features(name, context)))
    return tuple(examples)


def _train(rows):
    counts = {label: Counter() for label in ENVIRONMENTS}
    for _, label, (words, _, _) in rows:
        counts[label].update(words)
    vocabulary = set().union(*counts.values())
    denominators = {label: sum(inventory.values()) + len(vocabulary) for label, inventory in counts.items()}
    return counts, vocabulary, denominators


def _predict(features, model):
    words, corroborated, _ = features
    counts, vocabulary, denominators = model
    available = words & vocabulary
    if not available:
        return UNKNOWN, 0, []
    log_scores = {
        label: sum(math.log((counts[label][word] + 1) / denominators[label]) for word in sorted(available))
        for label in ENVIRONMENTS
    }
    highest = max(log_scores, key=log_scores.get)
    confidence = round(1 / sum(math.exp(value - log_scores[highest]) for value in log_scores.values()), 3)
    if not corroborated:
        return UNKNOWN, min(confidence, THRESHOLD - .01), sorted(available)
    return highest if confidence >= THRESHOLD else UNKNOWN, confidence, sorted(available)


EXAMPLES = _synthetic_rows()
MODEL = _train(EXAMPLES)


def _classify(features, model):
    words, _, hostname = features
    exact = sorted(hostname & EXACT_HOST_CUES.keys())
    labels = {EXACT_HOST_CUES[word] for word in exact}
    mixed = any(word in other_cues for label, other_cues in CUES.items() if label not in labels for word in words)
    metadata_cues = (words - hostname) & (CUE_WORDS | HINTS.keys())
    if len(labels) == 1 and not mixed and not metadata_cues:
        return next(iter(labels)), EXACT_HOST_CONFIDENCE, exact, "hostname rules"
    label, confidence, signals = _predict(features, model)
    return label, confidence, signals, "Naive Bayes"


def classify_environment(value, authoritative=None, context=None):
    if authoritative in ENVIRONMENTS:
        return {"label": authoritative, "confidence": 1, "model": "registry", "signals": ["Recorded environment tag"]}
    label, confidence, signals, method = _classify(_features(value, context or {}), MODEL)
    return {"label": label, "confidence": confidence, "model": method,
            "signals": [HINTS.get(word, word) for word in signals] or ["No recognized environment cues"]}


def evaluation_summary(predictions, labels):
    outcomes = (*labels, UNKNOWN)
    matrix = {actual: {predicted: 0 for predicted in outcomes} for actual in labels}
    folds = [{"fold": index + 1, "rows": 0, "matched": 0, "abstained": 0} for index in range(FOLDS)]
    calibration = [{"minimum": index / 5, "maximum": (index + 1) / 5, "rows": 0, "matched": 0, "confidence_sum": 0}
                   for index in range(5)]
    for fold, actual, predicted, confidence in predictions:
        matrix[actual][predicted] += 1
        matched = int(actual == predicted)
        folds[fold]["rows"] += 1
        folds[fold]["matched"] += matched
        folds[fold]["abstained"] += int(predicted == UNKNOWN)
        bucket = calibration[min(4, int(confidence * 5))]
        bucket["rows"] += 1
        bucket["matched"] += matched
        bucket["confidence_sum"] += confidence
    for bucket in calibration:
        total = bucket.pop("confidence_sum")
        bucket["mean_confidence"] = round(total / bucket["rows"], 3) if bucket["rows"] else None
    return {"folds": folds, "confusion": matrix, "calibration": calibration}


@lru_cache(maxsize=1)
def environment_report():
    predictions = []
    for fold in range(FOLDS):
        model = _train(row for row in EXAMPLES if row[0] != fold)
        for row_fold, label, features in EXAMPLES:
            if row_fold == fold:
                prediction, confidence, _, _ = _classify(features, model)
                predictions.append((fold, label, prediction, confidence))
    return {
        "algorithm": "Exact hostname rules and multinomial Naive Bayes", "dataset": "Synthetic labeled naming and HTTP metadata",
        "training_rows": len(EXAMPLES), "abstention_threshold": THRESHOLD, "seed": SEED,
        **evaluation_summary(predictions, ENVIRONMENTS),
    }
