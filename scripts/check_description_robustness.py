"""Measure wording sensitivity with fixed requests and an unchanged classifier."""
import json

from demo_mismatch import ROUTINE_ID, ROUTINE_REQUESTS, ADDED_REQUESTS
from permission_scoring import score_permissions
from score_permissions import load_scorer, predict_description, ROOT
from train_tfidf import MANIFEST, load_split

def main():
    split = json.loads(MANIFEST.read_text(encoding="utf-8"))["splits"]["validation"]
    original = next(row["description"] for row in load_split("validation", split) if row["package_id"] == ROUTINE_ID)
    texts = {
        "original_listing": original,
        "short_summary": "See local weather forecasts, track storms on radar, and get alerts for severe weather in your area.",
        "paraphrase_a": "Follow storms on a radar map, check the forecast near you, and receive warnings when severe weather approaches.",
        "paraphrase_b": "The app shows forecasts for your area, maps storms with radar and sends severe weather alerts.",
        "missing": "",
    }
    scorer = load_scorer()
    results = {}
    for label, text in texts.items():
        probabilities = predict_description(text, scorer) if text.strip() else None
        cases = {}
        for case, requests in (("routine", ROUTINE_REQUESTS), ("simulated", ROUTINE_REQUESTS + ADDED_REQUESTS)):
            result = score_permissions(probabilities, requests, scorer[1]) if probabilities is not None else None
            cases[case] = {"score": result["score"] if result else None,
                           "level": result["risk_level"] if result else None,
                           "flags": [flag["permission"] for flag in result["flags"]] if result else []}
        results[label] = cases
    output = ROOT / "reports/pilot-v1-description-robustness.json"
    output.write_text(json.dumps({"source": ROUTINE_ID, "variants": texts, "results": results}, indent=2), encoding="utf-8")
    print(json.dumps(results, indent=2))

if __name__ == "__main__":
    main()

