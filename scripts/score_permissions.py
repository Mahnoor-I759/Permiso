"""Run the PermissionWatch mismatch report on a local description and permissions."""
import argparse
import json
from pathlib import Path

import joblib

from permission_scoring import score_permissions
from train_minilm import MAX_TOKENS, MODEL, ROOT, encode, load_encoder

CONFIG = ROOT / "configs/permission-score.json"


def load_scorer():
    bundle = joblib.load(MODEL)
    policy = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    if set(bundle["labels"]) != set(policy["labels"]):
        raise ValueError("Scoring policy does not match the trained permission labels.")
    tokenizer, session = load_encoder()
    tokenizer.enable_truncation(max_length=MAX_TOKENS)
    tokenizer.enable_padding(pad_id=tokenizer.token_to_id("[PAD]"), pad_token="[PAD]")
    return bundle, policy, tokenizer, session


def predict_description(description, scorer):
    bundle, _, tokenizer, session = scorer
    if not description.strip():
        raise ValueError("Provide a nonempty app description.")
    embedding = encode([description], tokenizer, session)
    scores = bundle["model"].predict_proba(embedding)[0]
    return dict(zip(bundle["labels"], scores))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--description-file", type=Path, required=True)
    parser.add_argument("--permission", action="append", required=True, help="Repeat for each requested permission.")
    parser.add_argument("--category", help="Optional category for the simple allow-list comparison.")
    args = parser.parse_args()

    scorer = load_scorer()
    probabilities = predict_description(args.description_file.read_text(encoding="utf-8-sig"), scorer)
    result = score_permissions(probabilities, args.permission, scorer[1], args.category)
    print(json.dumps(result, indent=2))


if __name__ == "__main__":
    main()

