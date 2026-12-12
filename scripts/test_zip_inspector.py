"""Test ZIP inspection using in-memory archives and an optional known APK fixture."""
import argparse
import io
import json
import stat
import zipfile
from pathlib import Path

from zip_inspector import ENTRY_LIMIT, inspect_zip


def make_zip(entries):
    output = io.BytesIO()
    with zipfile.ZipFile(output, "w", compression=zipfile.ZIP_DEFLATED) as archive:
        for name, data in entries:
            archive.writestr(name, data)
    return output.getvalue()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--apk", type=Path, help="Known local APK fixture to inspect inside the ZIP.")
    parser.add_argument("--fixtures", type=Path, help="Optional directory for browser-test ZIP fixtures.")
    args = parser.parse_args()
    ordinary = make_zip([("notes/readme.txt", b"Hello from PermissionWatch."), ("summary.csv", b"item,count\nonions,4\n")])
    link = zipfile.ZipInfo("notes/link")
    link.create_system = 3
    link.external_attr = (stat.S_IFLNK | 0o777) << 16
    leaf = make_zip([("leaf.txt", b"Plain text.")])
    nested = make_zip([("second.zip", make_zip([("third.zip", leaf)]))])
    flagged = make_zip([
        ("notes/../readme.txt", b"Inert path marker."),
        ("repeated.txt", b" " * 65536),
        ("image.png", b"Plain text rather than image data."),
        ("notes/report.txt", b"Nothing to execute."),
        ("NOTES/REPORT.TXT", b"Duplicate by case."),
        (link, b"readme.txt"),
        ("first.zip", nested),
    ])
    ordinary_report = inspect_zip(ordinary)
    flagged_report = inspect_zip(flagged)
    assert ordinary_report["entries"] == 2 and not ordinary_report["findings"]
    expected = {
        "Unsafe path", "High compression ratio", "File type mismatch",
        "Duplicate path", "Symbolic link", "Nested archive", "Nesting depth limit",
    }
    assert {item["check"] for item in flagged_report["findings"]} == expected
    many = make_zip([(f"notes/{index}.txt", b"") for index in range(ENTRY_LIMIT + 1)])
    many_report = inspect_zip(many)
    assert many_report["findings"][0]["check"] == "Entry count limit"
    try:
        inspect_zip(b"Plain text.")
    except ValueError:
        pass
    else:
        raise AssertionError("Non-ZIP input did not raise an error.")
    output = {"ordinary": ordinary_report, "flagged": flagged_report,
              "entry_limit": many_report, "non_zip_rejected": True}
    fixtures = {"step11-ordinary.zip": ordinary, "step11-flagged.zip": flagged}
    if args.apk:
        with_apk = make_zip([("sample/app.apk", args.apk.read_bytes())])
        report = inspect_zip(with_apk)
        assert report["apks"][0]["package"] == "a2dp.Vol"
        assert len(report["apks"][0]["permissions"]) == 17
        output["embedded_apk"] = report
        fixtures["step11-embedded.zip"] = with_apk
    if args.fixtures:
        for name, data in fixtures.items():
            (args.fixtures / name).write_bytes(data)
    print(json.dumps(output, indent=2))


if __name__ == "__main__":
    main()

