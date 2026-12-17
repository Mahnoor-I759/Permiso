"""Regression checks for the four declared-permission review combinations."""

import json

from apk_code_scan import permission_usage
from permission_report import build_report, review_permissions
from permission_scoring import score_permissions
from score_permissions import CONFIG


def main():
    policy = json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    permission = "android.permission.CAMERA"
    for explained, used, expected in (
        (True, True, "Low"), (False, True, "High"),
        (False, False, "Medium"), (True, False, "Low"),
    ):
        scoring = score_permissions({"camera": 0.9 if explained else 0.1}, [permission], policy)
        scan = {
            "dex_files": 1, "permission_coverage": [permission],
            "permission_evidence": {permission: [{"api": "Camera.open"}]} if used else {},
        }
        rows = review_permissions([permission], scoring, scan, policy)
        report = build_report([permission], scoring, code_scan=scan, permission_reviews=rows)
        assert rows[0]["priority"] == expected
        assert report["review_priority"] == expected
        assert report["verdict"] == {"Low": "Approve", "Medium": "Review", "High": "Escalate"}[expected]
        assert report["permission_scoring"] == scoring
    assert permission_usage({"dex_files": 1, "permission_coverage": []}, [permission])["status"] == "Outside coverage"
    assert permission_usage({"error": "Invalid APK"}, [permission])["status"] == "Unavailable"
    print("Four priority rules, coverage status, and unchanged mismatch scores passed.")


if __name__ == "__main__":
    main()
