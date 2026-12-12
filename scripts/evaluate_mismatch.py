"""Evaluate mismatch flags using frozen settings and two evidence sources."""
import csv
import hashlib
import json
import random
import re
from collections import Counter, defaultdict
from copy import deepcopy
from pathlib import Path

import numpy as np
from sklearn.metrics import (
    average_precision_score, confusion_matrix, roc_auc_score, roc_curve,
)

from permission_scoring import score_permissions
from score_permissions import load_scorer
from train_minilm import encode
from train_tfidf import MANIFEST, ROOT, load_split

SOURCE = ROOT / "data/raw/step8/fidedroid-annotations.csv"
SOURCE_MD5 = "66fffce4ef714c1265c9f3ccae7b9066"
REVIEW = ROOT / "configs/step8-observed-review.json"
OUTPUT = ROOT / "reports/pilot-v1-mismatch-evaluation.json"
LABELS = {"camera": "Camera", "microphone": "Mircophone", "location": "Location"}
PATTERNS = {
    "weather": re.compile(r"\b(weather|forecasts?|rainfall|precipitation|storm tracker|temperature)\b"),
    "photography": re.compile(r"\b(photos?|photography|pictures?|cameras?|selfies?|snapshots?|photo editor)\b"),
}


def normalized(text):
    return " ".join(re.findall(r"\w+", text.casefold()))


def sentence_benchmark(training):
    if hashlib.md5(SOURCE.read_bytes()).hexdigest() != SOURCE_MD5:
        raise ValueError("The FideDroid CSV does not match the published file checksum.")
    train_texts = [normalized(row["description"]) for row in training]
    with SOURCE.open(encoding="utf-8-sig", newline="") as stream:
        rows = list(csv.DictReader(stream))
    candidates = defaultdict(list)
    for row in rows:
        text = normalized(row["text"])
        categories = [name for name, pattern in PATTERNS.items() if pattern.search(text)]
        if len(categories) != 1 or len(text.split()) < 8 or any(text in item for item in train_texts):
            continue
        supported = frozenset(key for key, column in LABELS.items() if row[column] == "1")
        candidates[categories[0]].append((row, supported, text))

    rng = random.Random(42)
    selected = {}
    seen_text = set()
    quotas = (
        ("weather", "location", 12), ("weather", None, 12),
        ("photography", "microphone", 6), ("photography", "location", 6),
        ("photography", "camera", 6), ("photography", None, 12),
    )
    for category, annotation, count in quotas:
        eligible = [
            item for item in candidates[category]
            if (annotation in item[1] if annotation else not item[1])
        ]
        taken = 0
        for row, supported, text in rng.sample(eligible, k=len(eligible)):
            if text in seen_text:
                continue
            seen_text.add(text)
            selected[row["id"]] = {
                "description": row["text"], "category": category,
                "reviews": {key: "supported" if key in supported else "mismatch" for key in LABELS},
            }
            taken += 1
            if taken == count:
                break
        if taken != count:
            raise ValueError(f"Not enough annotation examples for {category} / {annotation}.")
    return selected


def actual_benchmark(validation):
    by_package = {row["package_id"]: row for row in validation}
    observations = json.loads(REVIEW.read_text(encoding="utf-8-sig"))
    apps = {}
    for observation in observations:
        package = observation["package_id"]
        row = by_package[package]
        permission = observation["permission"]
        if row["labels"][permission] != 1:
            raise ValueError(f"Review is missing an observed store capability: {package}/{permission}")
        app = apps.setdefault(package, {
            "description": row["description"], "category": row["seed_category"].lower(),
            "reviews": {},
        })
        if permission in app["reviews"]:
            raise ValueError(f"Duplicate review: {package}/{permission}")
        app["reviews"][permission] = observation["review"]
    return apps


def score_pairs(apps, scorer):
    bundle, policy, tokenizer, session = scorer
    embeddings = encode([app["description"] for app in apps.values()], tokenizer, session)
    probabilities = bundle["model"].predict_proba(embeddings)
    unweighted = deepcopy(policy)
    for spec in unweighted["labels"].values():
        spec["weight"] = 1.0
    pairs = []
    for (key, app), scores in zip(apps.items(), probabilities):
        p = dict(zip(bundle["labels"], scores))
        for permission, review in app["reviews"].items():
            weighted = score_permissions(p, [permission], policy, app["category"])
            flat = score_permissions(p, [permission], unweighted, app["category"])
            category_flags = weighted["category_allowlist"]["flags"]
            if category_flags is None:
                raise ValueError(f"No category baseline for {app['category']}")
            flag = bool(weighted["flags"])
            if flag != bool(flat["flags"]):
                raise AssertionError("Sensitivity weights must not change the raw flags.")
            pairs.append({
                "source_id": key, "category": app["category"], "permission": permission,
                "review": review, "model_probability": float(p[permission]),
                "raw_flag": flag, "category_flag": permission in category_flags,
                "weighted_points": weighted["score"], "unweighted_points": flat["score"],
                "weighted_high": weighted["risk_level"] == "High",
                "unweighted_high": flat["risk_level"] == "High",
            })
    return pairs


def decision_metrics(truth, prediction):
    tn, fp, fn, tp = map(int, confusion_matrix(truth, prediction, labels=[0, 1]).ravel())
    precision = tp / (tp + fp) if tp + fp else 0.0
    recall = tp / (tp + fn) if tp + fn else 0.0
    return {
        "precision": precision, "recall": recall,
        "f1": 2 * precision * recall / (precision + recall) if precision + recall else 0.0,
        "tn": tn, "fp": fp, "fn": fn, "tp": tp,
    }


def ranking_metrics(truth, scores):
    fpr, tpr, thresholds = roc_curve(truth, scores)
    return {
        "roc_auc": float(roc_auc_score(truth, scores)),
        "average_precision": float(average_precision_score(truth, scores)),
        "roc_points": [
            {"fpr": float(x), "tpr": float(y), "threshold": float(t) if np.isfinite(t) else None}
            for x, y, t in zip(fpr, tpr, thresholds)
        ],
    }


def summarize(pairs):
    included = [row for row in pairs if row["review"] != "uncertain"]
    truth = [int(row["review"] == "mismatch") for row in included]
    methods = ("raw_flag", "category_flag", "weighted_high", "unweighted_high")
    return {
        "counts": dict(Counter(row["review"] for row in pairs)),
        "included_pairs": len(included),
        "classification": {
            **{name: decision_metrics(truth, [row[name] for row in included]) for name in methods},
            "always_flag": decision_metrics(truth, [True] * len(truth)),
        },
        "ranking": {
            name: ranking_metrics(truth, [row[name] for row in included])
            for name in ("weighted_points", "unweighted_points")
        },
        "raw_flag_disagreements_after_removing_weights": 0,
        "high_priority_changes_after_removing_weights": sum(
            row["weighted_high"] != row["unweighted_high"] for row in included
        ),
        "pairs": pairs,
    }


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    training = load_split("train", manifest["splits"]["train"])
    validation = load_split("validation", manifest["splits"]["validation"])
    excerpt_apps = sentence_benchmark(training)
    observed_apps = actual_benchmark(validation)
    scorer = load_scorer()
    excerpt_summary = summarize(score_pairs(excerpt_apps, scorer))
    observed_summary = summarize(score_pairs(observed_apps, scorer))
    report = {
        "dataset_version": manifest["dataset_version"],
        "external_source": "https://figshare.com/articles/dataset/Annotated_Android_App_Descriptions/14482917",
        "external_source_md5": SOURCE_MD5,
        "observed_review_sha256": hashlib.sha256(REVIEW.read_bytes()).hexdigest(),
        "mismatch_probability": scorer[1]["mismatch_probability"],
        "high_priority_score": scorer[1]["risk_levels"]["high"],
        "external_excerpt_pairs": {"excerpts": len(excerpt_apps), **excerpt_summary},
        "observed_validation_pairs": {"apps": len(observed_apps), **observed_summary},
    }
    OUTPUT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for label, summary in (("Human-annotated excerpt scenarios", excerpt_summary), ("Observed validation app pairs", observed_summary)):
        print(label)
        print(json.dumps({k: v for k, v in summary.items() if k not in {"pairs", "ranking"}}, indent=2))
        for key, values in summary["ranking"].items():
            print(key, {k: v for k, v in values.items() if k != "roc_points"})


if __name__ == "__main__":
    main()

