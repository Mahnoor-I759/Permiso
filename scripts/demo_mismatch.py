"""Verify the Step 7 routine and harmless synthetic reports and save the evidence."""
import json

from permission_scoring import score_permissions
from score_permissions import load_scorer, predict_description
from train_tfidf import MANIFEST, ROOT, load_split

REPORT = ROOT / "reports/pilot-v1-mismatch-demo.json"
ROUTINE_ID = "com.weather.Weather"
ROUTINE_REQUESTS = ["approximate location (network-based)", "precise location (GPS and network-based)"]
ADDED_REQUESTS = ["android.permission.READ_CONTACTS", "android.permission.RECORD_AUDIO"]


def verify_policy(probabilities, policy):
    # Aliases for the same capability contribute only once.
    single = score_permissions(probabilities, ["ACCESS_FINE_LOCATION"], policy)
    duplicate = score_permissions(
        probabilities, ["ACCESS_FINE_LOCATION", "android.permission.ACCESS_COARSE_LOCATION"], policy,
    )
    assert single == duplicate
    only_unknown = score_permissions(probabilities, ["READ_SMS"], policy)
    assert only_unknown["score"] is None and only_unknown["risk_level"] is None
    assert len(only_unknown["unsupported_permissions"]) == 1
    assert score_permissions(probabilities, [], policy)["score"] is None
    # A probability equal to the comparison cutoff is treated as expected.
    boundary = score_permissions(
        {"location": policy["mismatch_probability"]}, ["ACCESS_COARSE_LOCATION"], policy,
    )
    assert boundary["score"] == 0 and not boundary["flags"]
    return ["alias deduplication", "unsupported-only input", "empty list", "exact probability cutoff"]


def main():
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    validation = load_split("validation", manifest["splits"]["validation"])
    weather = next(row for row in validation if row["package_id"] == ROUTINE_ID)
    source = ROOT / "data/raw/step3/pilot.jsonl"
    with source.open(encoding="utf-8") as stream:
        original = next(row for row in map(json.loads, stream) if row["package_id"] == ROUTINE_ID)
    assert set(ROUTINE_REQUESTS) <= set(original["permissions"]["value"]["Location"])
    assert not weather["labels"]["read_contacts"] and not weather["labels"]["microphone"]

    scorer = load_scorer()
    probabilities = predict_description(weather["description"], scorer)
    policy = scorer[1]
    checks = verify_policy(probabilities, policy)
    routine = score_permissions(probabilities, ROUTINE_REQUESTS, policy, "weather")
    synthetic = score_permissions(probabilities, ROUTINE_REQUESTS + ADDED_REQUESTS, policy, "weather")
    assert routine["risk_level"] == "Low" and not routine["flags"], routine
    assert synthetic["risk_level"] == "High" and synthetic["score"] > routine["score"], synthetic
    assert {item["permission"] for item in synthetic["flags"]} == {"read_contacts", "microphone"}, synthetic
    assert synthetic["category_allowlist"]["flags"] == ["microphone", "read_contacts"]
    report = {
        "dataset_version": manifest["dataset_version"],
        "encoder": scorer[0]["encoder"],
        "routine": {
            "package_id": ROUTINE_ID, "title": original["title"],
            "scope": "Observed location labels only, not a full app permission review.",
            "requests": ROUTINE_REQUESTS, "result": routine,
        },
        "harmless_mismatch": {
            "scope": "Same description with two synthetic requests. This is not a claim about the real app.",
            "synthetic_requests": ADDED_REQUESTS, "result": synthetic,
        },
        "checks": checks + ["source lookup", "routine Low", "synthetic High", "category baseline"],
    }
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

