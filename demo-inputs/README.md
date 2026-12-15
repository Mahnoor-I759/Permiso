# PermissionWatch demo inputs

Upload the ZIP or PNG files from this folder to the matching dashboard view. The examples contain harmless test data and use reserved example domains.

| File | View | Expected findings |
| --- | --- | --- |
| [zip-inspection-demo.zip](zip-inspection-demo.zip) | Inspect ZIP | File type mismatch, high compression ratio, and a nested archive |
| [active-content-demo.zip](active-content-demo.zip) | Inspect ZIP | Active file types, URL indicators in an internet shortcut, and a file type mismatch |
| [phishing-style-demo-qr.png](phishing-style-demo-qr.png) | Links and QR | User information before the host, unencrypted HTTP, and a nonstandard port |
| [download-and-redirect-demo-qr.png](download-and-redirect-demo-qr.png) | Links and QR | An APK download path and a query parameter pointing to a different host |

[Demo URLs](urls.txt) contains the two QR payloads and a clean HTTPS comparison to paste into **Links and QR**.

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
