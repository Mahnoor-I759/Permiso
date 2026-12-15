"""Build exportable permission review reports."""

def build_report(entries, scoring=None, scoring_note=None, code_scan=None):
    verdict = "Review"
    reasons = []
    code_review = []
    if code_scan:
        if code_scan.get("error") or not code_scan["dex_files"]:
            code_review.append("APK bytecode coverage is unavailable.")
        for item in code_scan.get("context", []):
            if item["needs_review"]:
                detail = item["manifest_note"] or item.get("review_note") or f'description alignment {item["description_alignment"].lower()}'
                code_review.append(f'{item["category"]} call found in APK bytecode ({detail}).')
    if scoring is None or scoring["score"] is None:
        reasons.append(scoring_note or "No supported permissions were scored.")
    elif scoring["risk_level"] == "High":
        verdict = "Block"
        reasons.append("The permission mismatch reached the high-priority threshold.")
    elif scoring["risk_level"] == "Medium":
        reasons.append("The permission mismatch reached the medium-priority threshold.")
    elif scoring["unsupported_permissions"]:
        reasons.append("Some requested permissions are outside the scoring model.")
    elif not code_review:
        verdict = "Approve"
        reasons.append("The scored permissions fall below the medium-priority threshold.")
    reasons.extend(code_review)
    return {
        "verdict": verdict,
        "verdict_reasons": reasons,
        "requested_permissions": entries,
        "permission_scoring": scoring,
        "apk_code_scan": code_scan,
    }
