"""Compare description-only and evidence-assisted review on a frozen public APK pilot."""

import argparse
import hashlib
import json
from pathlib import Path

from apk_code_model import assess_code_context
from apk_code_scan import inspect_code
from apk_manifest import inspect_apk
from permission_report import build_report, review_permissions
from permission_scoring import score_permissions
from score_permissions import ROOT, load_scorer, predict_description

MANIFEST = ROOT / "configs/apk-review-pilot.json"
OUTPUT = ROOT / "reports/apk-review-pilot.json"
LEVELS = ("High", "Medium", "Low")


def strongest(priorities):
    return next((level for level in LEVELS if level in priorities), None)


def reference_priority(reviews, explained):
    """Apply the published rules to manual text annotations and observed code hits."""
    priorities = []
    for review in reviews:
        if review["explained"] is None:
            continue
        status = review["code_usage"]["status"]
        if status not in ("Found", "Not detected"):
            return None
        if review["permission"] in explained:
            priorities.append("Low")
        else:
            priorities.append("High" if status == "Found" else "Medium")
    return strongest(priorities)


def evaluate_app(spec, apk_dir, scorer):
    path = apk_dir / spec["filename"]
    data = path.read_bytes()
    if hashlib.sha256(data).hexdigest() != spec["sha256"]:
        raise ValueError("APK bytes do not match the pinned fixture.")
    inventory = inspect_apk(data)
    if inventory["package"] != spec["package"]:
        raise ValueError("APK package does not match the fixture manifest.")
    entries = [row["permission"] for row in inventory["permissions"]]
    scoring = score_permissions(predict_description(spec["description"], scorer), entries, scorer[1])
    baseline = build_report(entries, scoring)
    try:
        scan = inspect_code(data)
        scan = assess_code_context(scan, spec["description"], scorer, entries)
    except (ValueError, RuntimeError, OSError) as exc:
        scan = {"error": str(exc)}
    rows = review_permissions(entries, scoring, scan, scorer[1], declared=True)
    combined = build_report(entries, scoring, code_scan=scan, permission_reviews=rows)
    supported = [row for row in rows if row["explained"] is not None]
    reference = reference_priority(supported, spec["explained"])
    return {
        "package": spec["package"], "version": spec["version"],
        "declared": len(entries), "scored": len(supported),
        "code_status": scan.get("error") or f'{scan["dex_files"]} DEX files',
        "code_scan_available": bool(scan.get("dex_files") and not scan.get("error")),
        "description_score": scoring["score"],
        "description_priority": scoring["risk_level"], "description_verdict": baseline["verdict"],
        "three_source_priority": strongest([row["priority"] for row in supported]),
        "three_source_verdict": combined["verdict"],
        "reference_priority": reference,
        "verdict_reasons": combined["verdict_reasons"],
        "permissions": [{
            "label": row["label"], "permission": row["permission"],
            "human_explained": row["permission"] in spec["explained"],
            "model_explained": row["explained"], "code_usage": row["code_usage"],
            "priority": row["priority"], "reason": row["reason"],
        } for row in supported],
    }


def summarize(rows):
    successful = [row for row in rows if "error" not in row]
    comparable = [row for row in successful if row["reference_priority"] is not None]
    return {
        "total_apps": len(rows), "completed": len(successful),
        "code_scans_completed": sum(row["code_scan_available"] for row in successful),
        "with_scored_permissions": sum(row["scored"] > 0 for row in successful),
        "comparable_apps": len(comparable),
        "description_priority_agreement": sum(row["description_priority"] == row["reference_priority"] for row in comparable),
        "three_source_priority_agreement": sum(row["three_source_priority"] == row["reference_priority"] for row in comparable),
        "changed_verdicts": sum(row["description_verdict"] != row["three_source_verdict"] for row in successful),
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk-dir", type=Path, default=ROOT / "artifacts/apk-review-mirror")
    args = parser.parse_args()
    specs = json.loads(MANIFEST.read_text(encoding="utf-8"))["apps"]
    scorer = load_scorer()
    results = []
    for spec in specs:
        try:
            result = evaluate_app(spec, args.apk_dir, scorer)
        except (ValueError, RuntimeError, OSError) as exc:
            result = {"package": spec["package"], "version": spec["version"], "error": str(exc)}
        results.append(result)
        print(spec["package"], result.get("description_verdict"), result.get("three_source_verdict"),
              result.get("error", result.get("code_status")), flush=True)
    package_overlap = {}
    for split in ("train", "validation", "test"):
        split_path = ROOT / f"data/processed/pilot-v1/{split}.jsonl"
        if split_path.is_file():
            known = {json.loads(line)["package_id"] for line in split_path.read_text(encoding="utf-8").splitlines()}
            package_overlap[split] = sorted(known & {spec["package"] for spec in specs})
        else:
            package_overlap[split] = None
    report = {
        "method": "Exploratory sample of public APKs. Human labels describe explicit support in source-based paraphrases. Reference priority applies the policy to those labels and the same observed static code evidence; it is not independent malware or runtime ground truth.",
        "package_overlap_with_pilot_splits": package_overlap,
        "summary": summarize(results), "apps": results,
    }
    OUTPUT.write_text(json.dumps(report, indent=2, ensure_ascii=False), encoding="utf-8")
    print(report["summary"])


if __name__ == "__main__":
    main()
