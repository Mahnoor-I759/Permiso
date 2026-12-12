"""Collect a repeatable English/US Google Play pilot without downloading APKs."""
import csv
import hashlib
import json
import logging
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from pathlib import Path
from threading import Event

from google_play_scraper import app, permissions, search

ROOT = Path(__file__).resolve().parents[1]
RAW = ROOT / "data/raw/step3"
SEEDS = ROOT / "data/seeds/pilot.csv"
QUERIES = {
    "Tools": "unit converter tools",
    "Finance": "budget tracker finance",
    "Photography": "photo editor camera",
    "Games": "offline puzzle games",
    "Social": "social network community",
    "Communication": "messenger chat",
    "Productivity": "task manager productivity",
    "Health": "fitness workout tracker",
    "Education": "language learning education",
    "Shopping": "online shopping",
    "Weather": "weather forecast",
    "Music": "music player streaming",
}
LOCALE = {"lang": "en", "country": "us", "timeout": 18}
STOP = Event()


def now():
    return datetime.now(timezone.utc).isoformat()


def write_json(path, payload):
    temporary = path.with_suffix(".tmp")
    temporary.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    temporary.replace(path)


def run_lookup(method, argument, **kwargs):
    if STOP.is_set():
        return {"status": "paused_rate_limit"}
    try:
        result = method(argument, **LOCALE, **kwargs)
    except Exception as exc:
        message = str(exc)
        status = "rate_limited" if "429" in message else "error"
        if status == "rate_limited":
            STOP.set()
        logging.warning("%s %s: %s %s", method.__name__, argument, type(exc).__name__, message)
        return {"status": status, "type": type(exc).__name__, "message": message}
    return {"status": "ok" if result else "empty", "value": result}


def discover():
    search_dir = RAW / "search"
    search_dir.mkdir(parents=True, exist_ok=True)
    seen = set()
    seeds = []
    for category, query in QUERIES.items():
        cache = search_dir / f"{category.lower()}.json"
        if cache.exists():
            payload = json.loads(cache.read_text(encoding="utf-8"))
        else:
            logging.info("Searching %s: %s", category, query)
            payload = run_lookup(search, query, n_hits=15)
            if payload["status"] in {"ok", "empty"}:
                payload["collected_at"] = now()
                write_json(cache, payload)
        results = payload.get("value") or []
        # Include lower-ranked results as well as the first five.
        candidates = list(enumerate(results, start=1))
        candidates.sort(key=lambda item: (not (item[0] <= 5 or 9 <= item[0] <= 13), item[0]))
        selected = 0
        for rank, item in candidates:
            package = item.get("appId")
            if not package or package in seen:
                continue
            seen.add(package)
            seeds.append({
                "package_id": package, "seed_category": category, "query": query,
                "search_rank": rank, "store_category": item.get("genre"), "title": item.get("title"),
                "developer": item.get("developer"), "description": item.get("description"),
                "description_collected_at": payload.get("collected_at"),
                "validate_description": selected == 0,
            })
            selected += 1
            if selected == 10:
                break
        logging.info("%s selected %s distinct packages", category, selected)
    return seeds


def digest(description):
    return hashlib.sha256(" ".join((description or "").split()).encode()).hexdigest()


def collect(seed):
    key = hashlib.sha256(seed["package_id"].encode()).hexdigest()
    cache = RAW / "records" / f"{key}.json"
    if cache.exists():
        saved = json.loads(cache.read_text(encoding="utf-8"))
        if saved["permissions"]["status"] in {"ok", "empty"}:
            return saved
    package = seed["package_id"]
    result = run_lookup(permissions, package)
    validation = None
    if seed["validate_description"] or not (seed["description"] or "").strip():
        detail = run_lookup(app, package)
        metadata = detail.pop("value", None) or {}
        validation = {
            "status": detail["status"],
            "search_description_matches": (
                digest(seed["description"]) == digest(metadata.get("description"))
                if detail["status"] == "ok" else None
            ),
            "version": metadata.get("version"),
        }
        if metadata.get("description") and not (seed["description"] or "").strip():
            seed = {**seed, "description": metadata["description"], "description_collected_at": now()}
    row = {**seed, "permission_collected_at": now(), "permissions": result, "detail_validation": validation}
    write_json(cache, row)
    return row


def main():
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    (RAW / "records").mkdir(parents=True, exist_ok=True)
    SEEDS.parent.mkdir(parents=True, exist_ok=True)
    seeds = discover()
    if not seeds:
        raise SystemExit("No pilot seeds available.")
    columns = ["package_id", "seed_category", "query", "search_rank", "store_category"]
    with SEEDS.open("w", newline="", encoding="utf-8") as output:
        writer = csv.DictWriter(output, fieldnames=columns, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(seeds)
    snapshot = RAW / "pilot.jsonl"
    with ThreadPoolExecutor(max_workers=3) as pool, snapshot.open("w", encoding="utf-8") as output:
        for index, row in enumerate(pool.map(collect, seeds), start=1):
            output.write(json.dumps(row, ensure_ascii=False) + "\n")
            output.flush()
            if index % 10 == 0:
                logging.info("Recorded %s/%s packages", index, len(seeds))
    if STOP.is_set():
        raise SystemExit("Rate limited; partial output saved. Resume later using the same command.")


if __name__ == "__main__":
    main()

