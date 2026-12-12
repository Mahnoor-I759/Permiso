"""Measure pilot coverage without treating store labels as manifest declarations."""
import json
import math
import re
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data/raw/step3/pilot.jsonl"
REPORT = ROOT / "reports/pilot-feasibility.json"
SPECIFIC = {
    "Calendar", "Camera", "Contacts", "Location", "Microphone", "Phone",
    "Photos/Media/Files", "SMS", "Storage",
}
EXACT = re.compile(r"android\.permission\.[A-Z0-9_]+")


def main():
    categories = defaultdict(Counter)
    totals = Counter()
    groups = Counter()
    statuses = Counter()
    detail_checks = Counter()
    packages = set()
    descriptions = Counter()
    for line in RAW.read_text(encoding="utf-8").split("\n"):
        if not line:
            continue
        row = json.loads(line)
        package = row["package_id"]
        if package in packages:
            raise ValueError(f"Duplicate package ID: {package}")
        packages.add(package)
        description = " ".join((row.get("description") or "").casefold().split())
        if description:
            descriptions[description] += 1
        permissions = row["permissions"]
        payload = permissions.get("value") or {}
        nonempty = {
            group: [label.strip() for label in labels if isinstance(label, str) and label.strip()]
            for group, labels in payload.items() if isinstance(group, str) and isinstance(labels, list)
        }
        nonempty = {group: labels for group, labels in nonempty.items() if labels}
        flags = {
            "seeded": 1,
            "permission_attempted": permissions["status"] != "paused_rate_limit",
            "descriptions": bool(description),
            "nonempty_permission_responses": bool(nonempty),
            "paired_store_labels": bool(description and nonempty),
            "paired_specific_groups": bool(description and SPECIFIC.intersection(nonempty)),
            "paired_exact_ids": bool(description and any(
                EXACT.fullmatch(label) for labels in nonempty.values() for label in labels
            )),
        }
        categories[row["seed_category"]].update(flags)
        totals.update(flags)
        statuses[permissions["status"]] += 1
        if description:
            groups.update(nonempty.keys())
        check = row.get("detail_validation")
        if check:
            detail_checks[check["status"]] += 1
            if check["status"] == "ok":
                detail_checks["normalized_matches" if check["search_description_matches"] else "differences"] += 1

    projected = {}
    for field in ("paired_store_labels", "paired_specific_groups", "paired_exact_ids"):
        projected[field] = math.ceil(2000 * totals["seeded"] / totals[field]) if totals[field] else None
    report = {
        "locale": {"lang": "en", "country": "us"},
        "totals": dict(totals),
        "by_seed_category": {key: dict(value) for key, value in categories.items()},
        "permission_statuses": dict(statuses),
        "paired_store_group_counts": dict(groups.most_common()),
        "duplicate_normalized_description_rows": sum(value - 1 for value in descriptions.values()),
        "detail_description_checks": dict(detail_checks),
        "specific_group_names": sorted(SPECIFIC),
        "candidates_for_2000_at_observed_yield": projected,
    }
    REPORT.parent.mkdir(exist_ok=True)
    REPORT.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()



