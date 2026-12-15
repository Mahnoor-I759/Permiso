# Permiso
## PermissionWatch demo

[Demo inputs](demo-inputs/) contains the sample ZIPs, QR images, URL text, and links to the two tested APKs.

From the project folder, start the local demo in PowerShell.

    .\.venv\Scripts\python.exe -m streamlit run scripts/streamlit_app.py --server.address 127.0.0.1 --server.port 8501

Open [the local demo](http://127.0.0.1:8501) and choose an example, paste permission declarations, upload an APK, or inspect a ZIP. Select **Check permissions** to see the verdict, mismatch score, and per-permission findings. **Download report (JSON)** exports the verdict, reasons, evaluated permissions, and APK code findings when available. The permission scorer uses the trained Step 6 classifier and cached MiniLM files. The example buttons use the frozen pilot validation data.

The review opens with a permission mismatch gauge and a verdict. The **Permissions** tab compares supplied or declared permissions with monitored code calls and description fit. The **Code scan** tab includes cards with API names and expandable code locations. The **Report** tab exports the matrix and findings. **Evaluation** shows the saved pilot metrics, baseline comparison, and missed mismatches.

## APK code scan

Choose **Upload APK**, add the app description, and select **Scan APK**. Androguard looks for direct Android API calls in the APK's bundled DEX files. The dashboard charts the number of calls by capability and lists the API, calling method, DEX file, and bytecode offset. Coverage includes clipboard reads, installed-app queries, sensor listeners, audio-source setup, camera access, location lookups, SMS sending, and dynamic DEX loaders. Loader calls are flagged for review because they can load additional bytecode. The scan cannot determine what the loader receives or whether it ever runs.

MiniLM compares the app description with example descriptions of each detected capability. The second chart shows the difference between the similarity to the capability example and the highest similarity to three unrelated examples. A margin below 0.08 is labeled **Weak**. This threshold is heuristic. Weak or unavailable alignment, a missing camera or SMS declaration for the corresponding direct API call, a dynamic DEX loader, or unavailable DEX coverage can raise the verdict to **Review**. The original mismatch score keeps its existing calculation.

DEX findings describe calls present in the package. Runtime execution, successful data access, and data transmission remain unverified. The scan covers selected direct calls in root DEX files and can miss native code, reflection, or code loaded later. It accepts up to 16 DEX files totaling 32 MiB expanded and has a 25-second worker timeout.

## Permission verdict

**Block** starts at 55. **Review** starts at 25 and also applies when permission scoring is incomplete or the APK code scan flags a finding. **Approve** applies below 25 when all supplied permissions are scored and the available scan findings need no further review.

Choose **Links and QR** to check an HTTP or HTTPS URL for visible indicators, including executable download paths and parameters pointing to another host. Decoded URL payloads go through the same classifier. The tool also recognizes action QR codes such as Wi-Fi configuration and SMS composition. **Inspect ZIP** flags script, shortcut, and macro-capable file extensions, and checks the URL text in supported Windows internet shortcuts. The app never opens inspected destinations or executes archive contents.
