"""Train and validate the TF-IDF baseline without loading the test split."""
import hashlib
import json
import warnings
from importlib.metadata import version
from pathlib import Path

import joblib
import numpy as np
from sklearn.exceptions import ConvergenceWarning
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    average_precision_score,
    f1_score,
    precision_recall_fscore_support,
)
from sklearn.multiclass import OneVsRestClassifier
from sklearn.pipeline import Pipeline

ROOT = Path(__file__).resolve().parents[1]
DATASET = ROOT / "data/processed/pilot-v1"
MANIFEST = ROOT / "reports/pilot-v1-splits.json"
MODEL = ROOT / "artifacts/pilot-v1/tfidf-logistic.joblib"
REPORT = ROOT / "reports/pilot-v1-tfidf-validation.json"
THRESHOLD = 0.5


def load_split(name, metadata):
    path = DATASET / f"{name}.jsonl"
    if hashlib.sha256(path.read_bytes()).hexdigest() != metadata["sha256"]:
        raise ValueError(f"The frozen {name} split has changed.")
    with path.open(encoding="utf-8") as stream:
        records = [json.loads(line) for line in stream]
    if len(records) != metadata["rows"]:
        raise ValueError(f"Unexpected row count in {name}.")
    return records


def targets(records, labels):
    return np.array([[record["labels"][label] for label in labels] for record in records])


def evaluate(actual, probabilities, names, threshold):
    predicted = (probabilities >= threshold).astype(int)
    precision, recall, f1, support = precision_recall_fscore_support(
        actual, predicted, average=None, zero_division=0,
    )
    per_label = {}
    for index, name in enumerate(names):
        per_label[name] = {
            "precision": float(precision[index]),
            "recall": float(recall[index]),
            "f1": float(f1[index]),
            "support": int(support[index]),
            "predicted_positive": int(predicted[:, index].sum()),
            "average_precision": float(average_precision_score(actual[:, index], probabilities[:, index])),
        }
    return {
        "micro_f1": float(f1_score(actual, predicted, average="micro")),
        "macro_f1": float(f1_score(actual, predicted, average="macro")),
        "exact_match_accuracy": float(np.mean(np.all(actual == predicted, axis=1))),
        "per_label": per_label,
    }


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    labels = list(manifest["splits"]["train"]["positives"])
    train = load_split("train", manifest["splits"]["train"])
    validation = load_split("validation", manifest["splits"]["validation"])
    for field in ("package_id", "developer_key"):
        if {row[field] for row in train} & {row[field] for row in validation}:
            raise ValueError(f"Train and validation overlap on {field}.")

    train_text = [row["description"] for row in train]
    validation_text = [row["description"] for row in validation]
    train_y = targets(train, labels)
    validation_y = targets(validation, labels)
    model = Pipeline([
        ("tfidf", TfidfVectorizer(ngram_range=(1, 2), min_df=2, sublinear_tf=True)),
        ("classifier", OneVsRestClassifier(LogisticRegression(alpha=1.0, max_iter=1000))),
    ])
    with warnings.catch_warnings():
        warnings.simplefilter("error", ConvergenceWarning)
        model.fit(train_text, train_y)
    probabilities = model.predict_proba(validation_text)
    # A text-free reference predicts the training prevalence for every validation app.
    prevalence = np.broadcast_to(train_y.mean(axis=0), validation_y.shape)
    report = {
        "dataset_version": manifest["dataset_version"],
        "model": "tfidf_one_vs_rest_logistic_regression",
        "train_rows": len(train),
        "validation_rows": len(validation),
        "inputs_sha256": {name: manifest["splits"][name]["sha256"] for name in ("train", "validation")},
        "threshold": THRESHOLD,
        "feature_count": len(model.named_steps["tfidf"].vocabulary_),
        "settings": {
            "ngram_range": [1, 2], "min_df": 2, "sublinear_tf": True,
            "regularization_alpha": 1.0, "max_iter": 1000,
        },
        "versions": {name: version(name) for name in ("scikit-learn", "numpy", "scipy", "joblib")},
        "validation": evaluate(validation_y, probabilities, labels, THRESHOLD),
        "training_prevalence_reference": evaluate(validation_y, prevalence, labels, THRESHOLD),
    }
    MODEL.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({"model": model, "labels": labels, "threshold": THRESHOLD}, MODEL)
    # Reload our locally generated artifact and verify its output.
    reloaded = joblib.load(MODEL)
    np.testing.assert_allclose(probabilities, reloaded["model"].predict_proba(validation_text))
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

