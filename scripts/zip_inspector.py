"""Inspect ZIP metadata and bounded member content without writing files."""
import io
import re
import stat
import zipfile
from pathlib import PurePosixPath

from apk_manifest import inspect_apk
from link_inspection import classify_url

ZIP_LIMIT = 25 * 1024 * 1024
EXPANDED_LIMIT = 64 * 1024 * 1024
MEMBER_LIMIT = 16 * 1024 * 1024
ENTRY_LIMIT = 1000
MAX_DEPTH = 2
APK_COUNT = 4
MAX_RATIO = 100
ZIP_MAGIC = (b"PK\x03\x04", b"PK\x05\x06", b"PK\x07\x08")
READ_ERRORS = (zipfile.BadZipFile, RuntimeError, NotImplementedError, OSError)
ZIP_SUFFIXES = {".zip", ".apk", ".jar", ".docx", ".xlsx", ".pptx", ".odt", ".epub"}
ACTIVE_SUFFIXES = {".bat", ".cmd", ".ps1", ".js", ".vbs", ".wsf", ".hta", ".lnk", ".url", ".desktop", ".docm", ".xlsm", ".pptm"}
SHORTCUT_LIMIT = 4096


def content_kind(header):
    if header.startswith(ZIP_MAGIC):
        return "ZIP"
    if header.startswith(b"\x89PNG\r\n\x1a\n"):
        return "PNG"
    if header.startswith(b"\xff\xd8\xff"):
        return "JPEG"
    if header.startswith(b"%PDF-"):
        return "PDF"
    if header.startswith((b"MZ", b"\x7fELF")):
        return "executable header"
    return None


def inspect_zip(data):
    if len(data) > ZIP_LIMIT:
        raise ValueError("ZIP exceeds the 25 MiB upload limit.")
    result = {"entries": 0, "declared_bytes": 0, "findings": [], "apks": []}
    expanded_read = 0

    def flag(path, check, detail):
        result["findings"].append({"member": path, "check": check, "detail": detail})

    def scan(payload, parent, depth):
        nonlocal expanded_read
        with zipfile.ZipFile(io.BytesIO(payload)) as archive:
            entries = archive.infolist()
            result["entries"] += len(entries)
            result["declared_bytes"] += sum(entry.file_size for entry in entries)
            if result["entries"] > ENTRY_LIMIT:
                flag(parent or "(root)", "Entry count limit", "More than 1,000 cumulative entries. This archive level was skipped.")
                return
            if result["declared_bytes"] > EXPANDED_LIMIT:
                flag(parent or "(root)", "Expanded size limit", "More than 64 MiB declared across inspected levels. This level was skipped.")
                return
            seen = set()
            for entry in entries:
                name = entry.orig_filename.replace("\\", "/")
                path = f"{parent} / {name}" if parent else name
                unsafe = name.startswith("/") or re.match(r"^[a-zA-Z]:", name) or ".." in name.split("/") or "\0" in name
                if unsafe:
                    flag(path, "Unsafe path", "Absolute or traversing path, drive prefix, or embedded null.")
                folded = name.rstrip("/").casefold()
                if folded in seen:
                    flag(path, "Duplicate path", "Multiple entries share this case-insensitive path.")
                seen.add(folded)
                symlink = stat.S_ISLNK(entry.external_attr >> 16)
                if symlink:
                    flag(path, "Symbolic link", "Link target was left unread.")
                if entry.flag_bits & 1:
                    flag(path, "Encrypted entry", "Contents could not be inspected.")
                if entry.is_dir() or unsafe or symlink or entry.flag_bits & 1:
                    continue
                if entry.file_size > MEMBER_LIMIT:
                    flag(path, "Member size limit", "Member exceeds the 16 MiB read limit.")
                    continue
                if entry.file_size >= 64 * 1024 and entry.file_size / max(entry.compress_size, 1) > MAX_RATIO:
                    flag(path, "High compression ratio", "Declared size is over 100 times the compressed size.")
                    continue
                suffix = PurePosixPath(name).suffix.lower()
                if suffix in ACTIVE_SUFFIXES:
                    flag(path, "Active file type", f"The {suffix} extension is used for scripts, shortcuts, or macro-capable documents.")
                try:
                    with archive.open(entry) as stream:
                        header = stream.read(16)
                        kind = content_kind(header)
                        expected = {".png": "PNG", ".jpg": "JPEG", ".jpeg": "JPEG", ".pdf": "PDF"}.get(suffix)
                        if suffix in ZIP_SUFFIXES:
                            expected = "ZIP"
                        if (expected and kind != expected) or (
                            kind and not expected
                            and (kind != "executable header" or suffix not in {".exe", ".dll", ".elf"})
                        ):
                            flag(path, "File type mismatch", f"Extension {suffix or '(none)'} and header {kind or 'unknown'} differ.")
                        if kind == "executable header":
                            flag(path, "Executable header", "Header matches a Windows or ELF executable signature.")
                        if suffix == ".url" and kind != "ZIP" and entry.file_size <= SHORTCUT_LIMIT:
                            shortcut = header + stream.read(SHORTCUT_LIMIT + 1 - len(header))
                            encoding = "utf-16" if shortcut.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig"
                            match = re.search(r"^URL=(.+)$", shortcut.decode(encoding, errors="replace"), re.MULTILINE | re.IGNORECASE)
                            if match:
                                check = classify_url(match[1].strip())
                                for reason in check["reasons"]:
                                    flag(path, "Shortcut URL indicator", reason)
                        if kind != "ZIP" or suffix in ZIP_SUFFIXES - {".zip", ".apk"}:
                            continue
                        if depth >= MAX_DEPTH and suffix != ".apk":
                            flag(path, "Nesting depth limit", "Nested ZIP beyond two levels was skipped.")
                            continue
                        if suffix == ".apk" and len(result["apks"]) >= APK_COUNT:
                            flag(path, "APK inspection limit", "Only the first four eligible APKs were inspected.")
                            continue
                        if expanded_read + entry.file_size > EXPANDED_LIMIT:
                            flag(path, "Read budget exceeded", "Nested member exceeds the remaining 64 MiB read budget.")
                            continue
                        inner = header + stream.read(entry.file_size - len(header) + 1)
                        expanded_read += len(inner)
                        if len(inner) != entry.file_size:
                            flag(path, "Member read error", "Expanded member length differs from the directory entry.")
                            continue
                    if suffix == ".apk":
                        try:
                            result["apks"].append({"member": path, **inspect_apk(inner)})
                        except ValueError as exc:
                            result["apks"].append({"member": path, "error": str(exc)})
                    else:
                        flag(path, "Nested archive", "Nested ZIP reached for static inspection.")
                        scan(inner, path, depth + 1)
                except READ_ERRORS:
                    flag(path, "Member read error", "Member contents or nested ZIP could not be read.")

    try:
        scan(data, "", 0)
    except READ_ERRORS as exc:
        raise ValueError("Unable to read this ZIP archive.") from exc
    return result

