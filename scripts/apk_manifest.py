"""Read permission declarations from an APK without installing or extracting its files."""
import io
import json
import struct
import subprocess
import sys
import zipfile
from pathlib import Path

APK_LIMIT = 50 * 1024 * 1024
MANIFEST_LIMIT = 1024 * 1024
ANDROID = "{http://schemas.android.com/apk/res/android}"


def decode_manifest(data):
    from pyaxmlparser.axmlprinter import AXMLPrinter

    if len(data) < 8 or data[:2] != b"\x03\x00":
        raise ValueError("Expected a compiled Android manifest.")
    _, header, total = struct.unpack_from("<HHI", data)
    if header != 8 or total != len(data):
        raise ValueError("Invalid manifest length.")
    offset = header
    while offset < total:
        _, size, length = struct.unpack_from("<HHI", data, offset)
        if size < 8 or length < size or length > total - offset:
            raise ValueError("Invalid manifest chunk.")
        offset += length
    decoder = AXMLPrinter(data)
    root = decoder.get_xml_obj()
    if root is None or root.tag != "manifest":
        raise ValueError("No manifest root.")
    rows = []
    for item in root:
        if item.tag in ("uses-permission", "uses-permission-sdk-23", "uses-permission-sdk-m"):
            name = item.get(ANDROID + "name")
            if not name:
                raise ValueError("Permission declaration is missing its name.")
            rows.append({"permission": name, "declaration": item.tag,
                         "maxSdkVersion": item.get(ANDROID + "maxSdkVersion")})
    return {"package": root.get("package"), "permissions": rows}


def inspect_apk(data):
    if len(data) > APK_LIMIT:
        raise ValueError("APK exceeds the 50 MiB limit.")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            entries = [i for i in archive.infolist() if i.filename == "AndroidManifest.xml"]
            if len(entries) != 1:
                raise ValueError("Expected one root AndroidManifest.xml.")
            entry = entries[0]
            if entry.file_size > MANIFEST_LIMIT or entry.flag_bits & 1:
                raise ValueError("Manifest exceeds 1 MiB or is encrypted.")
            with archive.open(entry) as stream:
                manifest = stream.read(MANIFEST_LIMIT + 1)
            if len(manifest) != entry.file_size:
                raise ValueError("Manifest length mismatch.")
    except (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError) as exc:
        raise ValueError("Unable to read this APK archive.") from exc
    try:
        process = subprocess.run([sys.executable, str(Path(__file__).resolve())],
                                 input=manifest, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                                 timeout=12, check=True)
        return json.loads(process.stdout)
    except (subprocess.SubprocessError, ValueError) as exc:
        raise ValueError("Compiled manifest could not be decoded within the inspection limits.") from exc


if __name__ == "__main__":
    print(json.dumps(decode_manifest(sys.stdin.buffer.read(MANIFEST_LIMIT + 1))))

