"""Evaluate saved pilot models once on the frozen test split."""
import hashlib
import json

import joblib
from sklearn.metrics import multilabel_confusion_matrix

from train_minilm import MODEL as MINILM, MAX_TOKENS, encode, load_encoder
from train_tfidf import MODEL as TFIDF, MANIFEST, ROOT, THRESHOLD, evaluate, load_split, targets


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    splits = manifest["splits"]
    test = load_split("test", splits["test"])
    for name in ("train", "validation"):
        previous = load_split(name, splits[name])
        for field in ("package_id", "developer_key"):
            if {row[field] for row in previous} & {row[field] for row in test}:
                raise ValueError(f"Test overlaps {name} on {field}.")
    labels = list(splits["train"]["positives"])
    texts = [row["description"] for row in test]
    actual = targets(test, labels)
    tokenizer, session = load_encoder()
    truncated = sum(len(tokenizer.encode(text).ids) > MAX_TOKENS for text in texts)
    tokenizer.enable_truncation(max_length=MAX_TOKENS)
    tokenizer.enable_padding(pad_id=tokenizer.token_to_id("[PAD]"), pad_token="[PAD]")
    results = {}
    for name, path, features in (
        ("tfidf", TFIDF, texts), ("minilm", MINILM, encode(texts, tokenizer, session)),
    ):
        artifact = joblib.load(path)
        if artifact["labels"] != labels or artifact["threshold"] != THRESHOLD:
            raise ValueError(f"Incompatible artifact: {name}.")
        probabilities = artifact["model"].predict_proba(features)
        metrics = evaluate(actual, probabilities, labels, THRESHOLD)
        matrices = multilabel_confusion_matrix(actual, probabilities >= THRESHOLD)
        for label, matrix in zip(labels, matrices):
            metrics["per_label"][label]["confusion"] = dict(zip(("tn", "fp", "fn", "tp"), map(int, matrix.ravel())))
        metrics["model_sha256"] = hashlib.sha256(path.read_bytes()).hexdigest()
        results[name] = metrics
    report = {
        "test_apps": len(test), "test_sha256": splits["test"]["sha256"],
        "threshold": THRESHOLD, "minilm_truncated": truncated, "results": results,
    }
    destination = ROOT / "reports/pilot-v1-final-test.json"
    destination.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for name, metrics in results.items():
        print(name, {key: metrics[key] for key in ("micro_f1", "macro_f1", "exact_match_accuracy")})
        print({key: round(row["f1"], 3) for key, row in metrics["per_label"].items()})
    print(f"MiniLM truncated {truncated}/{len(test)} descriptions.")


if __name__ == "__main__":
    main()

