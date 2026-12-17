# PermissionWatch — evidence-based APK triage

## Problem and contribution

Android reviewers need to reconcile app descriptions, manifest declarations, and sensitive code calls. PermissionWatch combines those sources in an interactive review, with code locations and a priority for human investigation. The optional agent uses the same local tools.

Two recent research references support the problem:

- Chang Yue et al. (2025), *What's Done Is Not What's Claimed: Detecting and Interpreting Inconsistencies in App Behaviors*, NDSS. The paper compares Android behavior and user expectations using static analysis and explanatory text. It reports 1,664 risky inconsistencies in 413 of 10,878 examined apps. [Paper and conference record](https://www.ndss-symposium.org/ndss-paper/whats-done-is-not-whats-claimed-detecting-and-interpreting-inconsistencies-in-app-behaviors/)
- *XLMR4MD: New Vietnamese dataset and framework for detecting the consistency of description and permission in Android applications using large language models*, Computers & Security 140 (2024), article 103814. It evaluates description–permission consistency on Vietnamese app descriptions. [DOI](https://doi.org/10.1016/j.cose.2024.103814)

Potential reviewers include app store vetting teams, enterprise mobile device management teams, software developers, privacy auditors, and security analysts. The implementation is a lightweight static triage workflow. Its pilot text classifier covers six permission categories.

## Failure case for the presentation

The same public A2DP Volume APK was reviewed with three different descriptions. The package and code remained identical throughout.

| Description provided | Mismatch score | Evidence review |
| --- | ---: | --- |
| Shows the local weather forecast and radar. | 80.5 | Escalate; contacts unexplained, code match found |
| Automatically adjusts Bluetooth media volume, reads incoming text messages aloud and remembers your car's location. | 63.5 | Escalate; contacts and location flagged |
| Adjusts Bluetooth media volume, speaks incoming messages and looks up the sender in your contacts. Records the parked car location. | 59.3 | Escalate; contacts still flagged |

The second description paraphrases the published F-Droid listing. The third includes a more explicit contacts purpose. This is a model false-alarm example for the description–permission task: even with a plausible explicit contacts explanation, the pilot classifier still flags the permission. The static contacts query provides a separate evidence point and cannot resolve whether the behavior is justified. The reviewer should inspect the developer's explanation and calling method.

[A2DP Volume listing](https://f-droid.org/en/packages/a2dp.Vol/) · [Developer permission explanation](https://github.com/jroal/a2dpvolume/wiki/Permissions-Explanation)

## Training and evaluation boundaries

The frozen pilot dataset contains 120 apps, split into 84 training, 18 validation, and 18 test apps. The recorded checks found zero overlapping package IDs, developer keys, normalized descriptions, or near-duplicate pair crossings between the splits.

The external excerpt mismatch evaluation covers 162 description–permission pairs. Its raw flag precision is 96.5%, recall is 65.1%, and F1 is 77.7%. The figures measure description–permission mismatch detection, with a distinct dataset and task from the APK review pilot.

The reported 65.1% recall means approximately 35% of the labeled mismatches were missed in that evaluation. The threshold and evaluation results are documented in the pilot mismatch evaluation report.

## Full-system APK comparison

Fifteen distinct public F-Droid APKs were inspected using pinned versions and short paraphrases of their public listings. Every APK completed manifest and DEX inspection. Thirteen had declared permissions within the classifier's six-category scope. Five dashboard verdicts changed when evidence priority was included.

Eleven apps had enough covered permission evidence to apply the manual reference rules. Description-only priority matched the reference for 3 of 11 apps (27.3%). Three-source priority matched for 4 of 11 (36.4%). The reference combines human description annotations and the same observed code evidence. This small exploratory comparison shows where evidence changes triage and where the description classifier needs improvement.

The local frozen validation data had zero package-ID overlaps with the APK pilot. The training and held-out test datasets were unavailable locally for an overlap check. A2DP Volume was already a demo fixture, and several apps share a developer, so the sample provides limited independence and representativeness.

[Full APK pilot results](apk-review-pilot.json) · [Frozen source manifest](../configs/apk-review-pilot.json)

## Four-minute demo

1. Load the routine weather example. Show Approve and the original 0.0 mismatch score.
2. Load the simulated weather mismatch. Show Escalate, a 77.1 score, and the flagged contacts and microphone explanations.
3. Upload the A2DP Volume APK with the weather description. Expand the permission evidence and show the contacts query and calling method.
4. Repeat with the explicitly detailed A2DP description in the failure-case table. Explain the lower score and residual false alarm.
5. Show the Evaluation page and explain the 65.1% recall. If time permits, open the optional agentic review assistant and its tool log.
