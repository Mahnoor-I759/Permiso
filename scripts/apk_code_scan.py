"""Find selected direct Android API calls in an APK's bundled DEX bytecode."""

import io
import json
from pathlib import Path
import re
import subprocess
import sys
import zipfile

from apk_manifest import APK_LIMIT

DEX_LIMIT = 32 * 1024**2
DEX_COUNT_LIMIT = 16
SITE_LIMIT = 100
PERMISSION_SITE_LIMIT = 20

# Android permission names used by the pilot labels and the explicit fallback.
FALLBACK = {
    ("Landroid/media/AudioRecord;", "startRecording"): ("RECORD_AUDIO",),
    ("Landroid/media/MediaRecorder;", "setAudioSource"): ("RECORD_AUDIO",),
    ("Landroid/hardware/Camera;", "open"): ("CAMERA",),
    ("Landroid/hardware/camera2/CameraManager;", "openCamera"): ("CAMERA",),
    ("Landroid/location/LocationManager;", "getLastKnownLocation"): ("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"),
    ("Landroid/location/LocationManager;", "requestLocationUpdates"): ("ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION"),
    ("Landroid/telephony/SmsManager;", "sendTextMessage"): ("SEND_SMS",),
    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): ("SEND_SMS",),
}
PROVIDERS = {"READ_CONTACTS": ("ContactsContract", "content://com.android.contacts"),
             "READ_SMS": ("Telephony$Sms", "content://sms"),
             "READ_CALENDAR": ("CalendarContract", "content://com.android.calendar")}


def permission_name(value):
    value = value.strip()
    if value.casefold().startswith("android.permission."):
        return "android.permission." + value[len("android.permission."):].upper()
    return value if "." in value else "android.permission." + value.upper()


def permission_usage(scan, permissions):
    if not scan or scan.get("error") or not scan.get("dex_files"):
        return {"used": False, "evidence": [], "status": "Unavailable"}
    names = [permission_name(name) for name in permissions]
    evidence = [site for name in names for site in scan.get("permission_evidence", {}).get(name, [])]
    evidence = list({json.dumps(site, sort_keys=True): site for site in evidence}.values())
    covered = any(name in scan.get("permission_coverage", []) for name in names)
    return {"used": bool(evidence), "evidence": evidence,
            "status": "Found" if evidence else "Not detected" if covered else "Outside coverage"}


def check_code_usage(apk_path, permission):
    """Return static evidence for one Android permission, with a coverage status."""
    try:
        with Path(apk_path).open("rb") as source:
            data = source.read(APK_LIMIT + 1)
        return permission_usage(inspect_code(data), [permission])
    except (OSError, ValueError) as exc:
        return {"used": False, "evidence": [], "status": "Unavailable", "error": str(exc)}

APIS = {
    ("Landroid/content/ClipboardManager;", "getPrimaryClip"): "Clipboard read",
    ("Landroid/content/ClipboardManager;", "getText"): "Clipboard read",
    ("Landroid/content/pm/PackageManager;", "getInstalledPackages"): "Installed-app query",
    ("Landroid/content/pm/PackageManager;", "getInstalledApplications"): "Installed-app query",
    ("Landroid/hardware/SensorManager;", "registerListener"): "Sensor listener",
    ("Landroid/media/MediaRecorder;", "setAudioSource"): "Audio source setup",
    ("Landroid/hardware/Camera;", "open"): "Camera access",
    ("Landroid/hardware/camera2/CameraManager;", "openCamera"): "Camera access",
    ("Landroid/location/LocationManager;", "getLastKnownLocation"): "Location lookup",
    ("Landroid/location/LocationManager;", "requestLocationUpdates"): "Location lookup",
    ("Landroid/telephony/SmsManager;", "sendTextMessage"): "SMS sending",
    ("Landroid/telephony/SmsManager;", "sendMultipartTextMessage"): "SMS sending",
    ("Ldalvik/system/DexClassLoader;", "<init>"): "Dynamic DEX loading",
    ("Ldalvik/system/InMemoryDexClassLoader;", "<init>"): "Dynamic DEX loading",
}

# Opcodes for direct invoke instructions and their register-range forms.
INVOKE_OPCODES = {*range(0x6e, 0x73), *range(0x74, 0x79)}


def scan_bytecode(data):
    from androguard.core.dex import DEX
    from androguard.core.androconf import load_api_specific_resource_module

    if len(data) > APK_LIMIT:
        raise ValueError("APK exceeds the 50 MiB limit.")
    counts = {}
    sites = []
    # The same Androguard API-permission resource used by Analysis.get_permissions().
    # Match the invocation directly to avoid constructing a second whole-APK XREF.
    mappings = load_api_specific_resource_module("api_permission_mappings", 25) or {}
    mappings = {key.replace(" ", ""): values for key, values in mappings.items()}
    coverage = {p for values in mappings.values() for p in values}
    coverage.update(permission_name(p) for values in FALLBACK.values() for p in values)
    coverage.update(permission_name(p) for p in PROVIDERS)
    permission_evidence = {}

    def add_permission(permissions, site, source):
        for permission in permissions:
            matches = permission_evidence.setdefault(permission_name(permission), [])
            if len(matches) < PERMISSION_SITE_LIMIT:
                matches.append({**site, "source": source})

    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        entries = [entry for entry in archive.infolist()
                   if re.fullmatch(r"classes(?:[2-9]|[1-9][0-9]+)?\.dex", entry.filename)]
        if len(entries) != len({entry.filename for entry in entries}):
            raise ValueError("Duplicate root DEX filenames.")
        if len(entries) > DEX_COUNT_LIMIT or sum(entry.file_size for entry in entries) > DEX_LIMIT:
            raise ValueError("DEX scan limit exceeded (16 files and 32 MiB expanded).")
        for entry in entries:
            dex = DEX(archive.read(entry))
            targets = {}
            for index, reference in enumerate(dex.get_methods()):
                owner, name = reference.get_class_name(), reference.get_name()
                category = APIS.get((owner, name))
                signature = f"{owner}-{name}-{reference.get_descriptor()}".replace(" ", "")
                mapped = mappings.get(signature, [])
                fallback = FALLBACK.get((owner, name), ())
                provider_query = owner == "Landroid/content/ContentResolver;" and name == "query"
                if category or mapped or fallback or provider_query:
                    targets[index] = (category, f"{owner}->{name}", mapped, fallback, provider_query)
            if not targets:
                continue
            for caller in dex.get_encoded_methods():
                provider_matches = set()
                queries = []
                for offset, instruction in caller.get_instructions_idx():
                    opcode = instruction.get_op_value()
                    if opcode in (0x1a, 0x1b, 0x62):
                        value = instruction.get_output()
                        for permission, markers in PROVIDERS.items():
                            if any(marker in value for marker in markers):
                                provider_matches.add(permission)
                    if opcode not in INVOKE_OPCODES:
                        continue
                    target = targets.get(instruction.get_ref_kind())
                    if target is None:
                        continue
                    category, api, mapped, fallback, provider_query = target
                    site = {"api": api,
                            "caller": f"{caller.get_class_name()}->{caller.get_name()}{caller.get_descriptor()}",
                            "dex": entry.filename, "offset_bytes": offset,
                    }
                    if mapped:
                        add_permission(mapped, site, "Androguard API mapping (API 25)")
                    if fallback:
                        add_permission([p for p in fallback if permission_name(p) not in mapped], site, "Sensitive API fallback")
                    if provider_query:
                        queries.append(site)
                    if category:
                        counts[category] = counts.get(category, 0) + 1
                        if len(sites) < SITE_LIMIT:
                            sites.append({"category": category, **site})
                for query in queries:
                    add_permission(provider_matches, query, "Provider URI reference and query in the same method (heuristic)")
    return {
        "dex_files": len(entries), "call_counts": counts, "call_sites": sites,
        "call_sites_truncated": sum(counts.values()) > len(sites),
        "permission_coverage": sorted(coverage),
        "permission_evidence": permission_evidence,
        "permission_mapping_available": bool(mappings),
    }


def inspect_code(data):
    if len(data) > APK_LIMIT:
        raise ValueError("APK exceeds the 50 MiB limit.")
    try:
        process = subprocess.run(
            [sys.executable, str(Path(__file__).resolve())], input=data,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=25, check=False,
        )
        result = json.loads(process.stdout)
    except (subprocess.TimeoutExpired, OSError, ValueError) as exc:
        raise ValueError("The DEX scan could not complete within the inspection limits.") from exc
    if process.returncode:
        raise ValueError(result["error"])
    return result


if __name__ == "__main__":
    try:
        print(json.dumps(scan_bytecode(sys.stdin.buffer.read(APK_LIMIT + 1))))
    except ImportError:
        print(json.dumps({"error": "Install Androguard from requirements.txt to scan APK code."}))
        sys.exit(1)
    except (ValueError, zipfile.BadZipFile) as exc:
        print(json.dumps({"error": str(exc)}))
        sys.exit(1)
