"""Score permission mismatches from predicted store-label probabilities."""
import math


def normalize_permission(value):
    token = " ".join(value.strip().casefold().split())
    return token.removeprefix("android.permission.")


def score_permissions(probabilities, requested, policy, category=None):
    labels = policy["labels"]
    cutoff = policy["mismatch_probability"]
    aliases = {
        normalize_permission(alias): key
        for key, spec in labels.items()
        for alias in (key, *spec["aliases"])
    }
    supported = set()
    unsupported = {}
    for permission in requested:
        token = normalize_permission(permission)
        if token in aliases:
            supported.add(aliases[token])
        elif token:
            unsupported.setdefault(token, permission.strip())

    scored = []
    for key in sorted(supported):
        probability = float(probabilities[key])
        if not math.isfinite(probability) or not 0 <= probability <= 1:
            raise ValueError(f"Invalid probability for {key}")
        spec = labels[key]
        flagged = probability < cutoff
        points = 100 * spec["weight"] * (1 - probability) if flagged else 0.0
        reason = None
        if flagged:
            reason = (
                f"{spec['reason']} The pilot model assigned this capability "
                f"an estimated likelihood of {probability:.1%} given the description."
            )
        scored.append({
            "permission": key,
            "label": spec["display"],
            "expected_probability": probability,
            "weight": spec["weight"],
            "flagged": flagged,
            "points": points,
            "reason": reason,
        })
    scored.sort(key=lambda item: (-item["points"], item["permission"]))
    flags = [item for item in scored if item["flagged"]]
    score = round(max(item["points"] for item in scored), 1) if scored else None
    level = None
    if score is not None:
        thresholds = policy["risk_levels"]
        if score >= thresholds["high"]:
            level = "High"
        elif score >= thresholds["medium"]:
            level = "Medium"
        else:
            level = "Low"
    selected_category = normalize_permission(category) if category else None
    allowlist = policy["category_allowlists"].get(selected_category)
    rule_flags = sorted(supported.difference(allowlist)) if allowlist is not None else None
    return {
        "score": score,
        "risk_level": level,
        "evaluated_permissions": scored,
        "flags": flags,
        "unsupported_permissions": [
            {"input": value, "reason": "No matching permission target in the pilot model."}
            for value in unsupported.values()
        ],
        "category_allowlist": {"category": selected_category, "flags": rule_flags},
    }

