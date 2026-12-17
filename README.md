# Permiso
## PermissionWatch demo

[Demo inputs](demo-inputs/) contains sample ZIP archives and links to tested APKs.

From the project folder, start the local demo in PowerShell.

    .\.venv\Scripts\python.exe -m streamlit run scripts/streamlit_app.py --server.address 127.0.0.1 --server.port 8501

Open [the local demo](http://127.0.0.1:8501) and choose an example, paste permission declarations, upload an APK, or inspect a ZIP. Select **Check permissions** to see the verdict, mismatch score, and per-permission findings. **Download report (JSON)** exports the verdict, reasons, evaluated permissions, and APK code findings when available. The permission scorer uses the trained Step 6 classifier and cached MiniLM files. The example buttons use the frozen pilot validation data.

The review opens with a permission mismatch gauge and a verdict. The **Permissions** tab compares supplied or declared permissions with monitored code calls and description fit. The **Code scan** tab includes cards with API names and expandable code locations. The **Report** tab exports the matrix and findings. **Evaluation** shows the saved pilot metrics, baseline comparison, and missed mismatches.

### Three-source permission review

Upload an APK to compare manifest declarations, the original description-model score and static permission-related call evidence. The optional privacy policy field runs the same model separately on the first 256 tokens. Its score is experimental and does not change the description score or verdict.

The evidence review uses these priorities when the permission is scored and the code check has coverage:

| Explained | Code match | Review priority |
| --- | --- | --- |
| Yes | Found | Low (normal) |
| No | Found | High |
| No | Not detected | Medium (possible over-permissioning) |
| Yes | Not detected | Low (possible leftover feature) |

When a code scan is unavailable or a permission is outside coverage, the text-based priority is used. Unscored permissions have no description-based priority. Code matches are derived from Androguard's API 25 permission mapping and explicit fallbacks for camera, recording, location and SMS APIs, plus contacts, calendar and SMS provider query heuristics. The coverage statuses distinguish unavailable scans from absent matches and unmapped permissions. Static analysis can miss indirect calls, obfuscated or dynamically loaded code and native implementations. Bundled library calls may never run.

For a Python integration, import `check_code_usage` from `scripts/apk_code_scan.py` (with `scripts` on the Python import path). It accepts an APK path and an Android permission name and returns `used`, `evidence` and `status`. A scan failure also returns an error message. The dashboard scans an APK once and reuses its permission evidence for all declared permissions.

For a normal comparison, upload the linked TestActivity APK in [demo inputs](demo-inputs/) with “A simple Android test activity.” It has no declared permissions and no monitored calls. Upload the a2dp APK with the simulated description “Shows the local weather forecast and radar.” Contacts access has a code match and a high evidence review priority. Run `python scripts/test_permission_evidence.py` for the four rule combinations, including the possible over-permissioning case.

### Optional agentic review assistant

Set `GROQ_API_KEY`, `OPENAI_API_KEY`, or `ANTHROPIC_API_KEY` in the terminal that starts Streamlit. Provider selection prefers Groq, then OpenAI, then Anthropic. Groq offers a free plan with rate limits. Model overrides are `PERMISO_GROQ_MODEL` (default `openai/gpt-oss-20b`), `PERMISO_OPENAI_MODEL` (default `gpt-4.1-mini`), and `PERMISO_ANTHROPIC_MODEL` (default `claude-haiku-5-5`). The Groq SDK is included in the requirements.

Choose **Upload APK**, upload a file, enter its description and select **Run agentic review**. The native tool-calling loop allows the model to choose manifest inspection, scoring, checks for high-scoring permissions, and optional ZIP inspection. Every tool is bound to the single selected APK. The model orders the findings, and the application renders the scores, code evidence and reasons from the local tools. The downloadable report includes the full tool-call log. The original **Scan APK** button continues to run the local three-source review independently.

The hosted phase permits up to eight model turns and eight tool calls, uses a 15-second request timeout and checks a 90-second deadline between calls. An unavailable key, provider error, invalid plan or limit triggers a local fallback with the existing inspection and scoring functions. The fallback log is marked separately. Code checks are restricted to permissions whose existing points reach the high threshold in both paths.

Test with TestActivity for a clean comparison and the a2dp APK with the simulated weather description for a high contacts mismatch. A synthetic fixture combining the same manifest with TestActivity bytecode can exercise the over-permissioning case locally. Run `python scripts/test_agent.py` to verify both native API message formats and fallback with mocked responses.

Limits: a hosted model can choose an incomplete plan, and API requests incur provider-dependent token costs. The provider receives the supplied description and structured tool outputs, including code locations. The APK itself stays local. Static call coverage and the pilot description model have the same limitations as above. A high score is a signal for investigation. The assistant provides advice for the reviewer.

## APK code scan

Choose **Upload APK**, add the app description, and select **Scan APK**. Androguard looks for direct Android API calls in the APK's bundled DEX files. The dashboard charts the number of calls by capability and lists the API, calling method, DEX file, and bytecode offset. Coverage includes clipboard reads, installed-app queries, sensor listeners, audio-source setup, camera access, location lookups, SMS sending, and dynamic DEX loaders. Loader calls are flagged for review because they can load additional bytecode. The scan cannot determine what the loader receives or whether it ever runs.

MiniLM compares the app description with example descriptions of each detected capability. The second chart shows the difference between the similarity to the capability example and the highest similarity to three unrelated examples. A margin below 0.08 is labeled **Weak**. This threshold is heuristic. Weak or unavailable alignment, a missing camera or SMS declaration for the corresponding direct API call, a dynamic DEX loader, or unavailable DEX coverage can raise the verdict to **Review**. The original mismatch score keeps its existing calculation.

DEX findings describe calls present in the package. Runtime execution, successful data access, and data transmission remain unverified. The scan covers selected direct calls in root DEX files and can miss native code, reflection, or code loaded later. It accepts up to 16 DEX files totaling 32 MiB expanded and has a 25-second worker timeout.

## Permission verdict

The text score maps to low below 25, medium from 25, and high from 55. The three-source priority can change according to the evidence rules above. **Escalate** means high-priority investigation, **Review** means further assessment is appropriate, and **Approve** means no outstanding review concern was identified within the evaluated scope.

**Other tools** includes ZIP inspection, which flags script, shortcut, and macro-capable file extensions, and checks URL text inside supported Windows internet shortcuts. The app never opens inspected destinations or executes archive contents.

See [presentation notes](reports/review-presentation-notes.md) for the verified model failure case, research references and suggested demo.

### Full APK review pilot

The Evaluation page includes a comparison on 15 distinct public F-Droid APKs. The [pinned fixture manifest](configs/apk-review-pilot.json) contains version codes, source-based description paraphrases, manual permission-support labels, source URLs, and SHA-256 hashes. Download the listed APKs into a local folder and run `python scripts/evaluate_apk_review.py --apk-dir <folder>` to reproduce the [saved report](reports/apk-review-pilot.json).

The manual reference applies the priority rules to human description annotations and the same observed static evidence. It measures conditional agreement with the reference priority and is exploratory. Runtime behavior and malicious intent are outside the evaluation.
