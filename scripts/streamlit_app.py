"""PermissionWatch paste-input demo. Run with streamlit run scripts/streamlit_app.py."""
import json
import re
import tempfile
from pathlib import Path

import altair as alt
import streamlit as st

from apk_code_model import assess_code_context
from apk_code_scan import inspect_code
from apk_manifest import APK_LIMIT, inspect_apk
from dashboard_views import capability_matrix, show_evaluation, show_evidence_cards, show_summary
from demo_mismatch import ADDED_REQUESTS, ROUTINE_ID, ROUTINE_REQUESTS
from permission_report import build_report, review_permissions
from permission_scoring import score_permissions
from score_permissions import CONFIG, ROOT, load_scorer, predict_description
from zip_inspector import inspect_zip

st.set_page_config(page_title="PermissionWatch", layout="wide")
cached_scorer = st.cache_resource(load_scorer)


def example(mismatch):
    path = ROOT / "data/processed/pilot-v1/validation.jsonl"
    if not path.is_file():
        st.warning("The local weather example is unavailable. You can paste your own description.")
        return
    with path.open(encoding="utf-8") as source:
        row = next(item for item in map(json.loads, source) if item["package_id"] == ROUTINE_ID)
    st.session_state.description = row["description"]
    st.session_state.permissions = "\n".join(ROUTINE_REQUESTS + (ADDED_REQUESTS if mismatch else []))


def show_apk_inventory(inventory):
    st.subheader("Declared permissions")
    st.text(inventory["package"] or "Package name unavailable")
    if inventory["permissions"]:
        st.dataframe(inventory["permissions"], hide_index=True)
    else:
        st.info("The manifest declares no permissions.")
    st.caption("Inventory includes SDK-conditional declarations. Device applicability and runtime usage are unverified.")
    return [row["permission"] for row in inventory["permissions"]]


def show_code_scan(scan):
    st.subheader("Sensitive code findings")
    if scan.get("error"):
        st.warning(scan["error"])
        return
    st.caption(
        f'{scan["dex_files"]} DEX files scanned. Direct calls show what bundled code can try. '
        "Actual access and data collection require runtime evidence."
    )
    context = scan["context"]
    if not context:
        if not scan["dex_files"]:
            st.warning("The APK contains no root DEX files to scan.")
        else:
            st.info("No direct calls to the monitored APIs were found.")
        return

    data = alt.Data(values=context)
    calls = alt.Chart(data).mark_bar(color="#14758a", cornerRadiusEnd=4).encode(
        x=alt.X("call_sites:Q", title="Direct calls", axis=alt.Axis(tickMinStep=1)),
        y=alt.Y("category:N", title=None, sort="-x"),
        tooltip=["category:N", "call_sites:Q"],
    ).properties(title="Calls in bundled code")
    assessment = [row for row in context if row["similarity_margin"] is not None]
    if assessment:
        calls_panel, model_panel = st.columns(2)
        calls_panel.altair_chart(calls, width="stretch")
        model = alt.Chart(alt.Data(values=assessment)).mark_bar().encode(
            x=alt.X("similarity_margin:Q", title="Cosine similarity margin"),
            y=alt.Y("category:N", title=None),
            color=alt.Color(
                "description_alignment:N", title="Description fit",
                scale=alt.Scale(domain=["Weak", "Stronger"], range=["#b25a20", "#14758a"]),
            ),
            tooltip=["category:N", "description_alignment:N", "similarity_margin:Q"],
        ).properties(title="MiniLM description fit")
        model_panel.altair_chart(model, width="stretch")
        st.caption("The margin compares the description with capability examples and unrelated examples. It is a heuristic similarity score.")
    else:
        st.altair_chart(calls, width="stretch")
        st.caption("Description fit is unavailable. The model needs an app description and its local files.")

    show_evidence_cards(scan)


st.html("""
<style>
    .stMainBlockContainer { max-width: 72rem; padding-top: 3rem; }
    .pw-header {
        border-radius: 1rem;
        padding: clamp(1.4rem, 4vw, 2.8rem);
        margin-bottom: 0.75rem;
        background: linear-gradient(115deg, #101d33, #164156);
        color: #f1f7fa;
    }
    .pw-header h1 { margin: 0; padding: 0; color: inherit; }
    .pw-header p { margin: 0.5rem 0 0; color: #d1e6ed; }
    .pw-icon { color: #73e9c3; margin-right: 0.2em; }
</style>
<header class="pw-header">
    <h1><span aria-hidden="true" class="pw-icon">◈</span> PermissionWatch</h1>
    <p>Review Android permissions from three angles: declared, explained, and used in code.</p>
</header>
""")
mode = st.segmented_control(
    "Review method", ["Paste permissions", "Upload APK", "Evaluation", "Other tools"],
    default="Paste permissions", selection_mode="single",
)
if mode is None:
    st.stop()
if mode == "Evaluation":
    show_evaluation(ROOT / "reports")
    st.stop()
entries = []
apk_bytes = None
if mode == "Paste permissions":
    with st.container(border=True):
        st.subheader("Try an example")
        st.caption("Compare a weather app’s routine permissions with the same app requesting contacts and microphone access.")
        a, b = st.columns(2)
        a.button("Load routine weather example", on_click=example, args=(False,), width="stretch")
        b.button("Load simulated mismatch", on_click=example, args=(True,), width="stretch")
    context_panel, permissions_panel = st.columns([3, 2])
    description = context_panel.text_area("App description", key="description", height=190)
    permissions = permissions_panel.text_area(
        "Requested permissions", key="permissions", height=190,
        placeholder="android.permission.CAMERA",
        help="Use one permission per line or separate entries with commas.",
    )
    entries = [item.strip() for item in re.split(r"[,\n;]", permissions) if item.strip()]
elif mode == "Upload APK":
    uploaded = st.file_uploader("Android package", type=["apk"], max_upload_size=50)
    description = st.text_area("App description (optional)", key="apk_description", height=170)
    if uploaded is not None:
        try:
            if uploaded.size > APK_LIMIT:
                raise ValueError("APK exceeds the 50 MiB limit.")
            data = uploaded.getvalue()
            inventory = inspect_apk(data)
            entries = show_apk_inventory(inventory)
            apk_bytes = data
        except ValueError as exc:
            st.error(str(exc))
else:
    st.subheader("Other tools")
    st.caption("ZIP archive inspection")
    uploaded = st.file_uploader("ZIP archive", type=["zip"], max_upload_size=25)
    if uploaded is None:
        st.stop()
    try:
        report = inspect_zip(uploaded.getvalue())
    except ValueError as exc:
        st.error(str(exc))
        st.stop()
    st.subheader("ZIP inspection")
    entries_metric, size_metric, findings_metric = st.columns(3)
    entries_metric.metric("Archive entries", f'{report["entries"]:,}', border=True)
    size_metric.metric("Declared bytes", f'{report["declared_bytes"]:,}', border=True)
    findings_metric.metric("Static findings", len(report["findings"]), border=True)
    if report["findings"]:
        st.dataframe(report["findings"], hide_index=True)
    else:
        st.success("No findings from the static ZIP checks.")
    for apk in report["apks"]:
        if "error" in apk:
            st.error(f'{apk["member"]} ? {apk["error"]}')
    reports = [apk for apk in report["apks"] if "permissions" in apk]
    if not reports:
        st.stop()
    selected = st.selectbox(
        "Embedded APK", range(len(reports)), format_func=lambda index: reports[index]["member"],
    )
    entries = show_apk_inventory(reports[selected])
    description = st.text_area(
        "Embedded app description (optional)", key=f'zip-description-{uploaded.file_id}-{selected}', height=150,
    )
with st.expander("Advanced options · experimental privacy policy"):
    privacy_text = st.text_area("Privacy policy text", key=f"privacy-{mode}", height=120)
    st.caption("The same description model scores the first 256 tokens separately. It has not been validated on privacy policies.")
action = "Scan APK" if mode == "Upload APK" else "Check permissions"
agent_clicked = False
if mode == "Upload APK":
    normal_clicked = st.button(action, key="run_review", type="primary", width="stretch")
    with st.expander("Optional AI review assistant"):
        agent_clicked = st.button("Run agentic review", width="stretch", disabled=apk_bytes is None)
        st.caption("Agentic review sends the app description and structured tool results to the configured API provider. APK bytes stay local.")
else:
    normal_clicked = st.button(action, key="run_review", type="primary", width="stretch")

if agent_clicked:
    if not description.strip():
        st.warning("Enter an app description for the agentic review.")
        st.stop()
    from agent import run_agent

    with st.spinner("Review assistant gathering evidence…"):
        with tempfile.TemporaryDirectory(prefix="permissionwatch-") as directory:
            path = Path(directory) / "uploaded.apk"
            path.write_bytes(apk_bytes)
            result = run_agent(path, description)
    if result["mode"] == "fallback":
        st.warning(result["message"])
    else:
        st.success(f'Agentic review completed with {result["provider"]}.')
    st.subheader("Review assistant report")
    report = result["report"]
    st.write(report["summary"])
    if report.get("mismatch_score") is not None:
        st.metric("Description mismatch score", f'{report["mismatch_score"]:.1f} / 100')
    if report["flags"]:
        st.dataframe([{
            "Permission": item["permission"], "Score": item["score"],
            "Used in code?": item["used_in_code"], "Reason": item["reason"],
        } for item in report["flags"]], hide_index=True, width="stretch",
            column_config={"Score": st.column_config.NumberColumn(format="%.1f")})
    if report.get("unsupported_permissions"):
        st.caption("Permissions outside the description model")
        st.dataframe(report["unsupported_permissions"], hide_index=True)
    st.info(report["notice"])
    with st.expander("Agent tool-call log", expanded=True):
        for index, event in enumerate(result["log"], 1):
            st.markdown(f'**{index}. {event["tool"]}** · {event["phase"]}')
            st.json({"inputs": event["inputs"], "output": event["output"]}, expanded=False)
    st.download_button("Download assistant report (JSON)", json.dumps(result, indent=2, ensure_ascii=False),
                       file_name="permissionwatch-assistant.json", mime="application/json", on_click="ignore")
    st.stop()

if normal_clicked:
    if not entries and apk_bytes is None:
        st.warning("Provide declared permissions or upload an APK.")
        st.stop()
    scoring = None
    scoring_note = None
    scorer = None
    code_scan = None
    if apk_bytes is not None:
        try:
            with st.spinner("Scanning bundled Android bytecode…"):
                code_scan = inspect_code(apk_bytes)
        except ValueError as exc:
            code_scan = {"error": str(exc)}
    if not entries:
        scoring_note = "No declared permissions were supplied for mismatch scoring."
    elif description.strip():
        try:
            scorer = cached_scorer()
            probabilities = predict_description(description, scorer)
            scoring = score_permissions(probabilities, entries, scorer[1])
        except (OSError, ValueError, RuntimeError) as exc:
            st.error(f"Unable to load or run the local model. {exc}")
            scoring_note = "The local scorer was unavailable."
    else:
        scoring_note = "A description is required to calculate a mismatch score."
    if code_scan and "error" not in code_scan:
        if scorer is None and description.strip() and code_scan["call_counts"]:
            try:
                scorer = cached_scorer()
            except (OSError, ValueError, RuntimeError):
                pass
        try:
            code_scan = assess_code_context(code_scan, description, scorer, entries)
        except (OSError, ValueError, RuntimeError):
            code_scan = assess_code_context(code_scan, description, None, entries)
    policy = scorer[1] if scorer else json.loads(CONFIG.read_text(encoding="utf-8-sig"))
    privacy_scoring = None
    if privacy_text.strip() and entries:
        try:
            scorer = scorer or cached_scorer()
            privacy_scoring = score_permissions(predict_description(privacy_text, scorer), entries, scorer[1])
        except (OSError, ValueError, RuntimeError) as exc:
            st.warning(f"Privacy policy score unavailable: {exc}")
    reviews = review_permissions(entries, scoring, code_scan, policy, declared=True if mode != "Paste permissions" else None)
    report = build_report(entries, scoring, scoring_note, code_scan, reviews, privacy_scoring)

    source_label = "Supplied permissions" if mode == "Paste permissions" else "Declared in manifest"
    report["capability_matrix"] = capability_matrix(report, policy, source_label)
    st.divider()
    show_summary(report, policy)
    permissions_tab, code_tab, report_tab = st.tabs(["Permissions", "Code scan", "Report"])
    with permissions_tab:
        st.subheader("Capability matrix")
        st.dataframe(report["capability_matrix"], hide_index=True, width="stretch")
        st.caption("Code coverage and description fit are shown only where the checks could evaluate them.")
        if code_scan and code_scan.get("error"):
            st.warning(f'Code usage unavailable: {code_scan["error"]}')
        elif mode == "Upload APK" and code_scan and not code_scan.get("dex_files"):
            st.warning("Code usage unavailable: no root DEX files found.")
        if code_scan and not code_scan.get("permission_mapping_available") and not code_scan.get("error"):
            st.warning("Androguard's API-permission mapping is unavailable. Only explicit fallback checks were performed.")
        st.caption("Static code matches use Androguard's API 25 mapping and selected fallback checks. Fine and coarse location are grouped by the pilot model. Obfuscated, dynamically loaded, indirect and native calls may be missed. A bundled library call may not be intended or executed. Not detected indicates no matching static evidence.")
        if reviews:
            st.subheader("Permission evidence")
            st.dataframe([{
                "Permission": item["label"], "Declared": "Yes" if item["declared"] else "Supplied",
                "Explained": "Unavailable" if item["explained"] is None else "Yes" if item["explained"] else "No",
                "Used in code?": item["code_usage"]["status"], "Priority": item["priority"] or "Unavailable",
                "Reason": item["reason"],
            } for item in reviews], hide_index=True, width="stretch")
            with st.expander("Permission code evidence"):
                for item in reviews:
                    usage = item["code_usage"]
                    st.markdown(f'**{item["label"]}** · {usage["status"]}')
                    if usage["evidence"]:
                        st.dataframe(usage["evidence"], hide_index=True)
        if privacy_scoring is not None:
            st.subheader("Privacy policy assessment")
            score = privacy_scoring["score"]
            st.metric("Privacy policy mismatch", f"{score:.1f} / 100" if score is not None else "Unavailable")
            st.dataframe([{"Permission": item["label"], "Expected likelihood": f'{item["expected_probability"]:.1%}',
                           "Mismatch points": f'{item["points"]:.1f}'} for item in privacy_scoring["evaluated_permissions"]],
                         hide_index=True)
        if scoring and scoring["score"] is not None:
            for flag in scoring["flags"]:
                review = next(item for item in reviews if item["permission"] == flag["permission"])
                with st.container(border=True):
                    st.markdown(f'**{flag["label"]}** · {flag["points"]:.1f} points')
                    st.write(flag["reason"])
                    st.write(f'Used in code? {review["code_usage"]["status"]} · {review["priority"]} review priority')
            if not scoring["flags"]:
                st.success("No mismatch flagged among the supported permissions supplied.")
            with st.expander("Scored permissions"):
                st.caption("Expected likelihood is estimated from the first 256 tokens of the description.")
                likelihoods = alt.Chart(alt.Data(values=scoring["evaluated_permissions"])).mark_bar().encode(
                    x=alt.X("expected_probability:Q", title="Expected likelihood",
                            scale=alt.Scale(domain=[0, 1]), axis=alt.Axis(format="%")),
                    y=alt.Y("label:N", title=None, sort="x"),
                    color=alt.condition("datum.flagged", alt.value("#b25a20"), alt.value("#14758a")),
                    tooltip=[alt.Tooltip("label:N", title="Permission"),
                             alt.Tooltip("expected_probability:Q", title="Expected likelihood", format=".1%"),
                             alt.Tooltip("points:Q", title="Mismatch points", format=".1f")],
                )
                cutoff = alt.Chart(alt.Data(values=[
                    {"cutoff": policy["mismatch_probability"]},
                ])).mark_rule(strokeDash=[4, 4]).encode(x="cutoff:Q")
                st.altair_chart(likelihoods + cutoff, width="stretch")
                st.caption("The dashed line marks the mismatch threshold.")
                st.table([
                    {"Permission": item["label"], "Expected likelihood": f'{item["expected_probability"]:.1%}',
                     "Mismatch points": f'{item["points"]:.1f}'}
                    for item in scoring["evaluated_permissions"]
                ])
        else:
            st.info("Mismatch score unavailable.")
        if scoring and scoring["unsupported_permissions"]:
            st.markdown("**Unscored permissions**")
            for item in scoring["unsupported_permissions"]:
                st.text(item["input"])
    with code_tab:
        if code_scan is not None:
            show_code_scan(code_scan)
        else:
            st.info("Upload an APK to inspect its bundled bytecode.")
    with report_tab:
        st.subheader("Export review")
        st.download_button(
            "Download report (JSON)", json.dumps(report, indent=2, ensure_ascii=False),
            file_name="permissionwatch-report.json", mime="application/json", on_click="ignore",
        )
