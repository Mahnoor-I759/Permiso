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

    if len(data) > APK_LIMIT:
        raise ValueError("APK exceeds the 50 MiB limit.")
    counts = {}
    sites = []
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
                category = APIS.get((reference.get_class_name(), reference.get_name()))
                if category:
                    targets[index] = (category, f"{reference.get_class_name()}->{reference.get_name()}")
            if not targets:
                continue
            for caller in dex.get_encoded_methods():
                for offset, instruction in caller.get_instructions_idx():
                    if instruction.get_op_value() not in INVOKE_OPCODES:
                        continue
                    target = targets.get(instruction.get_ref_kind())
                    if target is None:
                        continue
                    category, api = target
                    counts[category] = counts.get(category, 0) + 1
                    if len(sites) < SITE_LIMIT:
                        sites.append({
                            "category": category, "api": api,
                            "caller": f"{caller.get_class_name()}->{caller.get_name()}{caller.get_descriptor()}",
                            "dex": entry.filename, "offset_bytes": offset,
                        })
    return {
        "dex_files": len(entries), "call_counts": counts, "call_sites": sites,
        "call_sites_truncated": sum(counts.values()) > len(sites),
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
