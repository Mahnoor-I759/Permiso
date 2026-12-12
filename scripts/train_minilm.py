"""Compare frozen all-MiniLM-L6-v2 embeddings on the pilot validation split."""
import json
import warnings
from importlib.metadata import version

import joblib
import numpy as np
import onnxruntime as ort
from sklearn.exceptions import ConvergenceWarning
from sklearn.linear_model import LogisticRegression
from sklearn.multiclass import OneVsRestClassifier
from tokenizers import Tokenizer

from fetch_minilm import DESTINATION, FILES, REPO, REVISION, verify_file
from train_tfidf import MANIFEST, REPORT as TFIDF_REPORT, ROOT, THRESHOLD, evaluate, load_split, targets

MODEL = ROOT / "artifacts/pilot-v1/minilm-logistic.joblib"
REPORT = ROOT / "reports/pilot-v1-minilm-validation.json"
MAX_TOKENS = 256
BATCH_SIZE = 8


def load_encoder():
    for relative_path, (algorithm, expected) in FILES.items():
        verify_file(DESTINATION / relative_path.rsplit("/", 1)[-1], algorithm, expected)
    tokenizer = Tokenizer.from_file(str(DESTINATION / "tokenizer.json"))
    tokenizer.no_truncation()
    tokenizer.no_padding()
    settings = ort.SessionOptions()
    settings.intra_op_num_threads = 2
    session = ort.InferenceSession(
        str(DESTINATION / "model.onnx"), sess_options=settings,
        providers=["CPUExecutionProvider"],
    )
    return tokenizer, session


def encode(texts, tokenizer, session):
    features = []
    required = {model_input.name for model_input in session.get_inputs()}
    for offset in range(0, len(texts), BATCH_SIZE):
        tokens = tokenizer.encode_batch(texts[offset:offset + BATCH_SIZE])
        arrays = {
            "input_ids": np.array([item.ids for item in tokens], dtype=np.int64),
            "attention_mask": np.array([item.attention_mask for item in tokens], dtype=np.int64),
            "token_type_ids": np.array([item.type_ids for item in tokens], dtype=np.int64),
        }
        (hidden,) = session.run(["last_hidden_state"], {key: arrays[key] for key in required})
        # Masked mean pooling followed by unit-length normalization, as on the model card.
        mask = arrays["attention_mask"][..., None].astype(np.float32)
        pooled = (hidden * mask).sum(axis=1) / mask.sum(axis=1).clip(min=1)
        features.append(pooled / np.linalg.norm(pooled, axis=1, keepdims=True).clip(min=1e-12))
    embeddings = np.concatenate(features, axis=0)
    if embeddings.shape != (len(texts), 384) or not np.isfinite(embeddings).all():
        raise ValueError("Unexpected MiniLM embedding shape or nonfinite values")
    np.testing.assert_allclose(np.linalg.norm(embeddings, axis=1), 1.0, atol=1e-6)
    return embeddings


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    baseline = json.loads(TFIDF_REPORT.read_text(encoding="utf-8"))
    labels = list(manifest["splits"]["train"]["positives"])
    roles = ("train", "validation")
    hashes = {name: manifest["splits"][name]["sha256"] for name in roles}
    if (
        baseline["inputs_sha256"] != hashes or baseline["threshold"] != THRESHOLD
        or list(baseline["validation"]["per_label"]) != labels
        or baseline["versions"]["scikit-learn"] != version("scikit-learn")
    ):
        raise ValueError("TF-IDF results must use the same splits, labels, threshold, and sklearn version.")

    alpha = baseline["settings"]["regularization_alpha"]
    max_iter = baseline["settings"]["max_iter"]
    train, validation = [load_split(name, manifest["splits"][name]) for name in roles]
    for field in ("package_id", "developer_key"):
        if {row[field] for row in train} & {row[field] for row in validation}:
            raise ValueError(f"Train and validation overlap on {field}.")
    train_text = [row["description"] for row in train]
    validation_text = [row["description"] for row in validation]

    tokenizer, session = load_encoder()
    truncation = {
        role: sum(len(tokenizer.encode(text).ids) > MAX_TOKENS for text in texts)
        for role, texts in zip(roles, (train_text, validation_text))
    }
    tokenizer.enable_truncation(max_length=MAX_TOKENS)
    tokenizer.enable_padding(pad_id=tokenizer.token_to_id("[PAD]"), pad_token="[PAD]")
    train_x = encode(train_text, tokenizer, session)
    validation_x = encode(validation_text, tokenizer, session)
    # The other texts in a batch should not influence the first vector through padding.
    np.testing.assert_allclose(
        validation_x[:1], encode(validation_text[:1], tokenizer, session),
        atol=5e-6, rtol=1e-5,
    )
    model = OneVsRestClassifier(LogisticRegression(alpha=alpha, max_iter=max_iter))
    with warnings.catch_warnings():
        warnings.simplefilter("error", ConvergenceWarning)
        model.fit(train_x, targets(train, labels))
    probabilities = model.predict_proba(validation_x)
    evaluation = evaluate(targets(validation, labels), probabilities, labels, THRESHOLD)
    reference = baseline["validation"]
    scores = ("micro_f1", "macro_f1", "exact_match_accuracy")
    report = {
        "dataset_version": manifest["dataset_version"],
        "encoder": {
            "id": REPO, "revision": REVISION, "format": "ONNX FP32", "provider": session.get_providers()[0],
            "dimensions": train_x.shape[1], "max_tokens": MAX_TOKENS, "truncated_descriptions": truncation,
            "pooling": "attention-masked mean and L2 normalization",
        },
        "train_rows": len(train), "validation_rows": len(validation), "inputs_sha256": hashes,
        "threshold": THRESHOLD, "settings": {"regularization_alpha": alpha, "max_iter": max_iter},
        "versions": {name: version(name) for name in ("scikit-learn", "onnxruntime", "tokenizers", "numpy")},
        "validation": evaluation,
        "tfidf_validation": reference,
        "delta_vs_tfidf": {score: evaluation[score] - reference[score] for score in scores},
    }
    MODEL.parent.mkdir(parents=True, exist_ok=True)
    joblib.dump({
        "model": model, "labels": labels, "threshold": THRESHOLD,
        "encoder": report["encoder"],
    }, MODEL)
    reloaded = joblib.load(MODEL)
    np.testing.assert_allclose(probabilities, reloaded["model"].predict_proba(validation_x))
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

