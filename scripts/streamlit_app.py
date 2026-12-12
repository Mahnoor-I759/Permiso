"""PermissionWatch paste-input demo. Run with streamlit run scripts/streamlit_app.py."""
import json
import re

import streamlit as st

from apk_manifest import APK_LIMIT, inspect_apk
from demo_mismatch import ADDED_REQUESTS, ROUTINE_ID, ROUTINE_REQUESTS
from permission_scoring import score_permissions
from score_permissions import ROOT, load_scorer, predict_description
from zip_inspector import inspect_zip

st.set_page_config(page_title="PermissionWatch", layout="centered")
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


st.title("PermissionWatch")
st.write("Check how well an app’s requested permissions fit its description.")
mode = st.radio("Input", ["Paste permissions", "Upload APK", "Inspect ZIP"], horizontal=True)
entries = []
if mode == "Paste permissions":
    a, b = st.columns(2)
    a.button("Load routine weather example", on_click=example, args=(False,))
    b.button("Load simulated mismatch", on_click=example, args=(True,))
    st.caption("Both examples use the same weather description. The simulated case adds contacts and microphone access.")
    description = st.text_area("App description", key="description", height=170)
    permissions = st.text_area("Requested permissions", key="permissions", placeholder="android.permission.CAMERA", help="Use one permission per line or separate entries with commas.")
    entries = [item.strip() for item in re.split(r"[,\n;]", permissions) if item.strip()]
elif mode == "Upload APK":
    uploaded = st.file_uploader("Android package", type=["apk"], max_upload_size=50)
    description = st.text_area("App description (optional)", key="apk_description", height=170)
    if uploaded is not None:
        try:
            if uploaded.size > APK_LIMIT:
                raise ValueError("APK exceeds the 50 MiB limit.")
            inventory = inspect_apk(uploaded.getvalue())
            entries = show_apk_inventory(inventory)
        except ValueError as exc:
            st.error(str(exc))
else:
    uploaded = st.file_uploader("ZIP archive", type=["zip"], max_upload_size=25)
    if uploaded is None:
        st.stop()
    try:
        report = inspect_zip(uploaded.getvalue())
    except ValueError as exc:
        st.error(str(exc))
        st.stop()
    st.subheader("ZIP inspection")
    st.write(f'{report["entries"]:,} entries ? {report["declared_bytes"]:,} declared bytes across inspected ZIP levels')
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
if st.button("Check permissions", type="primary"):
    if not entries:
        st.warning("Provide a permission list or select an APK with declared permissions.")
    elif not description.strip():
        st.info("Description missing. Permissions are available for review. Mismatch score unavailable.")
    else:
        try:
            scorer = cached_scorer()
            probabilities = predict_description(description, scorer)
            report = score_permissions(probabilities, entries, scorer[1])
        except (OSError, ValueError, RuntimeError) as exc:
            st.error(f"Unable to load or run the local model. {exc}")
        else:
            st.subheader("Permission report")
            if report["score"] is not None:
                st.metric("Mismatch score", f'{report["score"]:.1f} / 100', help="The highest sensitivity-weighted mismatch among supported permissions.")
                st.write(f'**Review priority** · {report["risk_level"]}')
                if report["flags"]:
                    for flag in report["flags"]:
                        st.markdown(f'**{flag["label"]}** · {flag["points"]:.1f} points')
                        st.write(flag["reason"])
                else:
                    st.success("No mismatch flagged among the supported permissions supplied.")
                st.caption("The pilot evaluates six capabilities using the first 256 tokens of the description.")
            else:
                st.info("No supplied permission matches the six pilot capabilities. A score is unavailable.")
            if report["unsupported_permissions"]:
                st.markdown("**Unscored permissions**")
                for item in report["unsupported_permissions"]:
                    st.text(item["input"])

