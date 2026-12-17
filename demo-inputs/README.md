# PermissionWatch demo inputs

Upload the ZIP files from this folder under **Other tools**. The examples contain harmless test data and use reserved example domains.

| File | View | Expected findings |
| --- | --- | --- |
| [zip-inspection-demo.zip](zip-inspection-demo.zip) | Other tools | File type mismatch, high compression ratio, and a nested archive |
| [active-content-demo.zip](active-content-demo.zip) | Other tools | Active file types, URL indicators in an internet shortcut, and a file type mismatch |

The archived QR images and [URL test strings](urls.txt) can be exercised using the standalone link-inspection functions in `scripts/link_inspection.py`.

## APK fixtures

Download the APKs directly from Androguard's public test collection, then choose **Upload APK**. The hashes identify the exact copies used for testing.

| APK | Description to enter | Expected findings |
| --- | --- | --- |
| [TestActivity.apk](https://raw.githubusercontent.com/androguard/androguard/master/tests/data/APK/TestActivity.apk) | A simple Android test activity. | Zero declared permissions and zero monitored call sites. Permission mismatch score unavailable. |
| [a2dp.Vol_137.apk](https://raw.githubusercontent.com/androguard/androguard/master/tests/data/APK/a2dp.Vol_137.apk) | Shows the local weather forecast and radar. | Three installed-app queries and four location call sites. The supplied weather description is a simulated mismatch. |

```text
TestActivity.apk   3bb32dd50129690bce850124ea120aa334e708eaa7987cf2329fd1ea0467a0eb
a2dp.Vol_137.apk   fb913cccb0957c5b52caea48c3ef7a3ce1d616219b47eed65482097920fe8cc5
```

The APK scan reports code present in the package. Runtime execution and data access are outside the demo.
