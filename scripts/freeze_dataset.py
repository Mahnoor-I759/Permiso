"""Freeze a developer-grouped pilot dataset from visible Play Store labels."""
import hashlib
import itertools
import json
import random
import re
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SOURCE = ROOT / "data/raw/step3/pilot.jsonl"
LABELS = ROOT / "configs/pilot-labels.json"
OUTPUT = ROOT / "data/processed/pilot-v1"
REPORT = ROOT / "reports/pilot-v1-splits.json"
SPLITS = {"train": 0.70, "validation": 0.15, "test": 0.15}
SEED = 42
TRIALS = 2000
SIMILARITY = 0.80


def normalize(value):
    return " ".join(unicodedata.normalize("NFKC", value or "").casefold().split())


def developer_key(value):
    return "".join(char for char in normalize(value) if char.isalnum())


def checksum(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def clean(source, rules):
    records = []
    exclusions = Counter()
    seen_packages = set()
    seen_text = set()
    with source.open(encoding="utf-8") as stream:
        original = sorted((json.loads(line) for line in stream), key=lambda row: row["package_id"])
    for row in original:
        package = row["package_id"]
        description = (row.get("description") or "").strip()
        text_key = normalize(description)
        developer = developer_key(row.get("developer"))
        response = row["permissions"]
        payload = response.get("value") or {}
        if not text_key or not developer:
            exclusions["missing_description_or_developer"] += 1
            continue
        if response["status"] != "ok" or not payload:
            exclusions["missing_permission_response"] += 1
            continue
        if package in seen_packages or text_key in seen_text:
            exclusions["duplicate_package_or_description"] += 1
            continue
        seen_packages.add(package)
        seen_text.add(text_key)
        store_groups = defaultdict(set)
        for group, phrases in payload.items():
            store_groups[normalize(group)].update(normalize(phrase) for phrase in phrases)
        labels = {
            label: int(any(
                store_groups[normalize(group)].intersection(map(normalize, phrases))
                for group, phrases in groups.items()
            ))
            for label, groups in rules.items()
        }
        records.append({
            "package_id": package, "description": description, "developer_key": developer,
            "seed_category": row["seed_category"], "store_category": row["store_category"],
            "description_collected_at": row["description_collected_at"],
            "permission_collected_at": row["permission_collected_at"], "labels": labels,
        })
    return records, dict(exclusions), len(original)


def shingles(text):
    words = re.findall(r"\w+", normalize(text))
    return set(zip(words, words[1:], words[2:]))


def grouped(records):
    parent = list(range(len(records)))

    def root(index):
        while parent[index] != index:
            parent[index] = parent[parent[index]]
            index = parent[index]
        return index

    def join(first, second):
        parent[root(first)] = root(second)

    by_developer = {}
    for index, row in enumerate(records):
        first = by_developer.setdefault(row["developer_key"], index)
        join(first, index)

    features = [shingles(row["description"]) for row in records]
    near_pairs = []
    for first, second in itertools.combinations(range(len(records)), 2):
        union = features[first] | features[second]
        if union and len(features[first] & features[second]) / len(union) >= SIMILARITY:
            join(first, second)
            near_pairs.append([records[first]["package_id"], records[second]["package_id"]])
    output = defaultdict(list)
    for index, row in enumerate(records):
        output[root(index)].append(row)
    return list(output.values()), near_pairs


def counts(rows):
    labels = Counter()
    categories = Counter()
    for row in rows:
        labels.update(row["labels"])
        categories[row["seed_category"]] += 1
    return labels, categories


def choose_split(groups, records):
    rng = random.Random(SEED)
    combined_labels, combined_categories = counts(records)
    targets = {name: round(fraction * len(records)) for name, fraction in SPLITS.items()}
    best = None
    best_cost = float("inf")
    for _ in range(TRIALS):
        ordered = rng.sample(groups, k=len(groups))
        sets = {name: [] for name in SPLITS}
        for group in ordered:
            name = max(SPLITS, key=lambda split: (targets[split] - len(sets[split])) / targets[split])
            sets[name].extend(group)
        cost = 0
        for name, rows in sets.items():
            positives, categories = counts(rows)
            if any(not 3 <= positives[label] <= len(rows) - 3 for label in combined_labels):
                break
            size_error = abs(len(rows) - targets[name])
            label_error = sum(abs(positives[label] - total * SPLITS[name]) for label, total in combined_labels.items())
            category_error = sum(abs(categories[category] - total * SPLITS[name]) for category, total in combined_categories.items())
            cost += 5 * size_error + label_error + category_error
        else:
            if cost < best_cost:
                best, best_cost = sets, cost
    if best is None:
        raise ValueError("No split satisfies the positive and negative support floor.")
    return best


def write_frozen(path, content):
    if path.exists() and path.read_bytes() != content:
        raise ValueError(f"Frozen file differs: {path}. Create a new dataset version.")
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(content)


def main():
    rules = json.loads(LABELS.read_text(encoding="utf-8-sig"))
    records, exclusions, source_count = clean(SOURCE, rules)
    groups, near_pairs = grouped(records)
    splits = choose_split(groups, records)
    assignment = {row["package_id"]: name for name, rows in splits.items() for row in rows}
    assert len(assignment) == len(records) == sum(map(len, splits.values()))
    assert all(assignment[first] == assignment[second] for first, second in near_pairs)
    for left, right in itertools.combinations(splits.values(), 2):
        for key in ("package_id", "developer_key", "description"):
            assert not ({normalize(row[key]) for row in left} & {normalize(row[key]) for row in right})

    summary = {}
    for name, rows in splits.items():
        rows.sort(key=lambda row: row["package_id"])
        destination = OUTPUT / f"{name}.jsonl"
        write_frozen(destination, "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows).encode())
        positives, categories = counts(rows)
        summary[name] = {
            "rows": len(rows), "developers": len({row["developer_key"] for row in rows}),
            "positives": dict(positives), "negatives": {label: len(rows) - n for label, n in positives.items()},
            "search_categories": dict(categories), "sha256": checksum(destination),
        }
    report = {
        "dataset_version": "pilot-v1", "source_rows": source_count, "clean_rows": len(records),
        "exclusions": exclusions, "developer_groups": len({row["developer_key"] for row in records}),
        "split_groups": len(groups), "seed": SEED, "candidate_splits": TRIALS,
        "near_duplicate_word_trigram_jaccard": SIMILARITY,
        "near_duplicate_pairs": near_pairs,
        "overlap_checks": {"package": 0, "developer_key": 0, "normalized_description": 0, "near_duplicate_pair_crossings": 0},
        "source_sha256": checksum(SOURCE), "label_rules_sha256": checksum(LABELS), "splits": summary,
    }
    write_frozen(REPORT, (json.dumps(report, indent=2) + "\n").encode())
    print(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()

