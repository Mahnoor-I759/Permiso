"""Build exportable permission review reports."""

from apk_code_scan import permission_usage
from permission_scoring import normalize_permission

MODEL_PERMISSIONS = {
    "camera": ("CAMERA",),
    "microphone": ("RECORD_AUDIO",),
    "location": ("ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION"),
    "read_contacts": ("READ_CONTACTS",),
    "read_calendar": ("READ_CALENDAR",),
    "display_overlay": ("SYSTEM_ALERT_WINDOW",),
}
CODE_MODEL_LABELS = {"Camera access": "camera", "Audio source setup": "microphone", "Location lookup": "location"}


def review_permissions(entries, scoring, scan, policy, declared=None):
    evaluated = {item["permission"]: item for item in (scoring or {}).get("evaluated_permissions", [])}
    aliases = {normalize_permission(alias): key for key, spec in policy["labels"].items()
               for alias in (key, *spec["aliases"])}
    reviews = {}
    for entry in entries:
        key = aliases.get(normalize_permission(entry))
        identifier = key or entry
        if identifier in reviews:
            continue
        item = evaluated.get(key)
        usage = permission_usage(scan, MODEL_PERMISSIONS.get(key, (entry,)))
        explained = None if item is None else not item["flagged"]
        priority = None
        if explained is not None:
            if usage["status"] == "Found":
                priority = "Low" if explained else "High"
                reason = "Explained capability with a code match." if explained else "Unexplained capability with a code match."
            elif usage["status"] == "Not detected":
                priority = "Low" if explained else "Medium"
                reason = "Possible leftover capability." if explained else "Possible over-permissioning."
            else:
                points = item["points"]
                bands = policy["risk_levels"]
                priority = "High" if points >= bands["high"] else "Medium" if points >= bands["medium"] else "Low"
                reason = "Text-based priority; code evidence unavailable or outside coverage."
        else:
            reason = "Description-model assessment unavailable for this permission."
        reviews[identifier] = {
            "permission": identifier, "label": policy["labels"][key]["display"] if key else entry,
            "declared": declared, "explained": explained, "code_usage": usage, "priority": priority, "reason": reason,
        }
    return list(reviews.values())


def build_report(entries, scoring=None, scoring_note=None, code_scan=None, permission_reviews=None, privacy_scoring=None):
    verdict = "Review"
    reasons = []
    code_review = []
    priorities = [item["priority"] for item in permission_reviews or [] if item["priority"]]
    priority = next((level for level in ("High", "Medium", "Low") if level in priorities),
                    scoring["risk_level"] if scoring else None)
    if code_scan:
        if code_scan.get("error") or not code_scan["dex_files"]:
            code_review.append("APK bytecode coverage is unavailable.")
        for item in code_scan.get("context", []):
            assessed = next((review for review in permission_reviews or []
                             if review["permission"] == CODE_MODEL_LABELS.get(item["category"])
                             and review["explained"] is not None), None)
            if assessed and item["manifest_note"] is None and not item.get("review_note"):
                continue
            if item["needs_review"]:
                detail = item["manifest_note"] or item.get("review_note") or f'description alignment {item["description_alignment"].lower()}'
                code_review.append(f'{item["category"]} call found in APK bytecode ({detail}).')
    if code_review and priority in (None, "Low"):
        priority = "Medium"
    if scoring is None or scoring["score"] is None:
        reasons.append(scoring_note or "No supported permissions were scored.")
    elif priority == "High":
        verdict = "Escalate"
        reasons.append("Permission review reached high priority.")
    elif priority == "Medium":
        reasons.append("Permission review reached medium priority.")
    elif scoring["unsupported_permissions"]:
        reasons.append("Some requested permissions are outside the scoring model.")
    elif not code_review:
        verdict = "Approve"
        reasons.append("The scored permissions fall below the medium-priority threshold.")
    for review in permission_reviews or []:
        if review["explained"] is not False and not (verdict == "Approve" and review["explained"] is True):
            continue
        usage = review["code_usage"]
        origin = "declared" if review["declared"] else "supplied"
        fit = "supported by the description" if review["explained"] else "weak description fit"
        detail = f'{review["label"]} {origin}, {fit}, code evidence {usage["status"].lower()}.'
        if usage["evidence"]:
            site = usage["evidence"][0]
            detail += f' Example: {site["api"]} in {site.get("caller", "a bundled method")}.'
        reasons.append(detail)
    reasons.extend(code_review)
    return {
        "verdict": verdict,
        "verdict_reasons": reasons,
        "requested_permissions": entries,
        "permission_scoring": scoring,
        "permission_reviews": permission_reviews or [],
        "review_priority": priority,
        "privacy_policy_scoring": privacy_scoring,
        "apk_code_scan": code_scan,
    }
