"""Render PermissionWatch's review summary, evidence, and pilot evaluation."""

import json
import math
from collections import defaultdict

import altair as alt
import streamlit as st

from permission_scoring import normalize_permission
from apk_code_scan import permission_usage
from permission_report import MODEL_PERMISSIONS

CODE_CAPABILITIES = {
    "Camera access": ("camera", "Opens a camera device to capture images or video."),
    "Audio source setup": ("microphone", "Configures an audio source for recording."),
    "Clipboard read": (None, "Reads content you copied to the clipboard."),
    "Installed-app query": (None, "Asks Android for a list of visible installed apps."),
    "Sensor listener": (None, "Registers to receive readings from a device sensor."),
    "Location lookup": ("location", "Looks up the last known location or requests location updates."),
    "SMS sending": (None, "Attempts to send a text message through Android's SMS service."),
    "Dynamic DEX loading": (None, "Can load DEX bytecode from a file or memory at runtime. The source and contents are unverified."),
}
LEVEL_COLORS = ["#2bb788", "#f1b843", "#ec6473"]


def gauge_angle(value):
    return math.pi * (value / 100 - 0.5)


def show_summary(report, policy):
    scoring = report["permission_scoring"]
    score = scoring["score"] if scoring else None
    bands = policy["risk_levels"]
    with st.container(border=True):
        dial, decision = st.columns([3, 2], vertical_alignment="center")
        with dial:
            st.markdown("**Permission mismatch**")
            if score is None:
                st.info("Mismatch score unavailable.")
            else:
                points = [0, bands["medium"], bands["high"], 100]
                segments = [
                    {"start": gauge_angle(start), "end": gauge_angle(end), "color": color}
                    for start, end, color in zip(points, points[1:], LEVEL_COLORS)
                ]
                arcs = alt.Chart(alt.Data(values=segments)).mark_arc(
                    innerRadius=90, outerRadius=120, stroke="#141e2e", strokeWidth=2,
                ).encode(
                    y=alt.value(132),
                    theta=alt.Theta("start:Q", scale=None),
                    theta2="end:Q",
                    color=alt.Color("color:N", scale=None, legend=None),
                )
                pointer = alt.Chart(alt.Data(values=[{
                    "start": gauge_angle(score) - 0.018, "end": gauge_angle(score) + 0.018,
                }])).mark_arc(innerRadius=80, outerRadius=126, color="#fff").encode(
                    y=alt.value(132), theta=alt.Theta("start:Q", scale=None), theta2="end:Q",
                )
                dial_text = alt.Chart(alt.Data(values=[{"score": f"{score:.1f} / 100"}])).mark_text(
                    fontSize=25, fontWeight="bold", color="#f1f5fc",
                ).encode(y=alt.value(108), text="score:N")
                st.altair_chart((arcs + pointer + dial_text).properties(height=146), width="stretch")
                st.markdown(
                    f':green-badge[Low · < {bands["medium"]}] '
                    f':orange-badge[Medium · {bands["medium"]} to < {bands["high"]}] '
                    f':red-badge[High · ≥ {bands["high"]}]'
                )
        with decision:
            st.caption("Review verdict")
            color = {"Approve": "green", "Review": "orange", "Escalate": "red"}[report["verdict"]]
            st.markdown(f'## :{color}[{report["verdict"]}]')
            if score is not None:
                severity = scoring["risk_level"]
                st.badge(f"{severity} permission mismatch", color={"Low": "green", "Medium": "orange", "High": "red"}[severity])
            if report.get("review_priority"):
                priority = report["review_priority"]
                st.badge(f"{priority} evidence review priority", color={"Low": "green", "Medium": "orange", "High": "red"}[priority])
            for reason in report["verdict_reasons"]:
                st.write(reason)


def capability_matrix(report, policy, source_label):
    supplied = {normalize_permission(item) for item in report["requested_permissions"]}
    scoring = report["permission_scoring"] or {}
    permission_fit = {item["permission"]: item for item in scoring.get("evaluated_permissions", [])}
    scan = report["apk_code_scan"] or {}
    code_context = {item["category"]: item for item in scan.get("context", [])}
    reviews = {item["permission"]: item for item in report.get("permission_reviews", [])}
    permission_code = {permission: category for category, (permission, _) in CODE_CAPABILITIES.items() if permission}
    rows = []
    capabilities = [
        (item["display"], key, permission_code.get(key))
        for key, item in policy["labels"].items()
    ] + [(category, None, category) for category, (permission, _) in CODE_CAPABILITIES.items() if permission is None]
    for label, permission, category in capabilities:
        spec = policy["labels"].get(permission)
        if spec:
            aliases = {normalize_permission(alias) for alias in (permission, *spec["aliases"])}
            declaration = "✓ Yes" if supplied & aliases else "— No"
        elif category == "SMS sending":
            declaration = "✓ Yes" if "send_sms" in supplied else "— No"
        else:
            declaration = "API has no dedicated runtime permission prompt"

        context = code_context.get(category)
        if not category:
            found = "— Outside scan coverage"
        elif not scan.get("dex_files"):
            found = "— Code scan unavailable"
        elif context:
            found = f'✓ {context["call_sites"]} direct call(s)'
        else:
            found = "— No monitored call found"

        if permission in permission_fit:
            evaluated = permission_fit[permission]
            status = "⚠ Mismatch" if evaluated["flagged"] else "✓ Expected"
            fit = f'{status} · {evaluated["expected_probability"]:.1%}'
        elif context and context["description_alignment"] != "Unavailable":
            fit = "⚠ Weak code fit" if context["description_alignment"] == "Weak" else "✓ Stronger code fit"
        else:
            fit = "— Unavailable"
        review = reviews.get(permission)
        if review:
            found = review["code_usage"]["status"]
        elif permission in MODEL_PERMISSIONS:
            found = permission_usage(scan, MODEL_PERMISSIONS[permission])["status"]
        rows.append({"Capability": label, source_label: declaration, "Used in code?": found,
                     "Fits description": fit, "Review priority": review["priority"] if review else None})
    return rows


def show_evidence_cards(scan):
    st.markdown("#### API calls and code locations")
    groups = defaultdict(list)
    for site in scan["call_sites"]:
        groups[(site["category"], site["api"])].append(site)
    known_context = {item["category"]: item for item in scan["context"]}
    for (category, api), sites in groups.items():
        context = known_context[category]
        with st.container(border=True):
            st.markdown(f"**{category}**")
            st.code(api, language=None)
            st.write(CODE_CAPABILITIES[category][1])
            if context["needs_review"]:
                st.badge("Review", color="orange")
            if context["manifest_note"]:
                st.caption(context["manifest_note"])
            if context.get("review_note"):
                st.caption(context["review_note"].capitalize() + ".")
            with st.expander(f"Code locations · {len(sites)}"):
                st.dataframe(
                    [{"Caller": site["caller"], "DEX file": site["dex"], "Byte offset": site["offset_bytes"]}
                     for site in sites], hide_index=True,
                )
    if scan["call_sites_truncated"]:
        st.caption("Showing the first 100 call sites. Chart totals cover all matches.")


def show_evaluation(reports):
    st.subheader("Permission model evaluation")
    try:
        pilot = json.loads((reports / "pilot-v1-mismatch-evaluation.json").read_text(encoding="utf-8"))
        heldout = json.loads((reports / "pilot-v1-final-test.json").read_text(encoding="utf-8"))
    except (OSError, ValueError):
        st.warning("The saved pilot evaluation reports are unavailable.")
        return
    pairs = pilot["external_excerpt_pairs"]
    classification = pairs["classification"]
    flagged = classification["raw_flag"]
    st.caption(f'{pairs["included_pairs"]} excerpt–permission pairs from {pairs["excerpts"]} app description excerpts.')
    for column, name in zip(st.columns(3), ("Precision", "Recall", "F1")):
        column.metric(name, f'{flagged[name.lower()]:.1%}', border=True)
    rows = [
        {"Method": label, "Metric": metric, "Score": classification[key][metric.lower()]}
        for label, key in (("MiniLM mismatch flag", "raw_flag"), ("Category rule", "category_flag"), ("Flag every pair", "always_flag"))
        for metric in ("Precision", "Recall", "F1")
    ]
    chart = alt.Chart(alt.Data(values=rows)).mark_bar().encode(
        x=alt.X("Score:Q", scale=alt.Scale(domain=[0, 1]), axis=alt.Axis(format="%")),
        y=alt.Y("Metric:N", sort=["Precision", "Recall", "F1"]),
        yOffset="Method:N",
        color=alt.Color("Method:N", scale=alt.Scale(range=["#f1b843", "#93a5c2", "#2bb788"])),
        tooltip=["Method:N", "Metric:N", alt.Tooltip("Score:Q", format=".1%")],
    )
    st.altair_chart(chart, width="stretch")
    st.table([
        {"Outcome": label, "Pairs": flagged[key]}
        for label, key in (("Correctly flagged", "tp"), ("Missed mismatches", "fn"),
                           ("Incorrectly flagged", "fp"), ("Correctly accepted", "tn"))
    ])
    st.caption("The mismatch evaluation measures description and permission pairs. APK code findings and runtime behavior are outside this evaluation.")
    with st.expander(f'Permission prediction · {heldout["test_apps"]} held-out apps'):
        st.table([
            {"Model": label, "Micro F1": f'{heldout["results"][key]["micro_f1"]:.1%}',
             "Exact-match accuracy": f'{heldout["results"][key]["exact_match_accuracy"]:.1%}'}
            for label, key in (("MiniLM", "minilm"), ("TF-IDF baseline", "tfidf"))
        ])
    pilot_path = reports / "apk-review-pilot.json"
    if not pilot_path.is_file():
        return
    st.divider()
    st.subheader("Full APK review pilot")
    try:
        apk_pilot = json.loads(pilot_path.read_text(encoding="utf-8"))
    except (OSError, ValueError):
        st.warning("The saved APK review pilot is unavailable.")
        return
    summary = apk_pilot["summary"]
    first, second, third, fourth = st.columns(4)
    first.metric("APK inspections", f'{summary["completed"]} / {summary["total_apps"]}', border=True)
    second.metric("Scored apps", summary["with_scored_permissions"], border=True)
    third.metric("Code scans completed", summary.get("code_scans_completed", 0), border=True)
    fourth.metric("Changed verdicts", summary["changed_verdicts"], border=True)
    st.caption(apk_pilot["method"])
    st.dataframe([{
        "App": row["package"], "Version": row["version"],
        "Mismatch score": row.get("description_score"),
        "Text verdict": row.get("description_verdict"),
        "Evidence verdict": row.get("three_source_verdict"),
        "Manual reference priority": row.get("reference_priority"),
        "Text priority": row.get("description_priority"),
        "Three-source priority": row.get("three_source_priority"),
        "Code coverage": row.get("code_status", row.get("error")),
    } for row in apk_pilot["apps"]], hide_index=True, width="stretch")
    count = summary["comparable_apps"]
    if count:
        st.write(f'Description-only priority agrees on {summary["description_priority_agreement"]} of {count} '
                 f'comparable apps. Three-source priority agrees on {summary["three_source_priority_agreement"]} of {count}.')
    with st.expander("Failure case · A2DP Volume"):
        st.write("Weather description · 80.5; Bluetooth and location description · 63.5; detailed contacts explanation · 59.3. "
                 "The pilot still flags contacts even when the description explicitly explains it.")
        st.caption("The APK and its static code evidence are identical across the three descriptions.")
