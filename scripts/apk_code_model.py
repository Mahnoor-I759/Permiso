"""Use the existing MiniLM encoder to assess the context of detected API calls."""

from train_minilm import encode

CAPABILITY_EXAMPLES = {
    "Clipboard read": "A clipboard manager that reads copied text and keeps a copy and paste history.",
    "Installed-app query": "An app launcher that lists installed applications and lets users find and open them.",
    "Sensor listener": "A motion tracker that uses phone sensors to measure movement, orientation, and acceleration.",
    "Audio source setup": "An audio recorder that captures microphone input and records voice or sound.",
    "Camera access": "A camera app that uses the device camera to take photos, scan images, and record video.",
    "Location lookup": "A navigation app that uses the phone's GPS location to show where you are and track your route.",
    "SMS sending": "A texting app for composing and sending SMS messages to phone numbers.",
    "Dynamic DEX loading": "A plugin host that loads external Android bytecode modules at runtime to add functionality.",
}
BASELINE_EXAMPLES = [
    "Check the weather, local temperature, radar, and daily forecast.",
    "Read articles, bookmark stories, and get the latest news.",
    "Organize tasks, plan your day, and set reminders.",
]
MANIFEST_PERMISSIONS = {
    "Camera access": ("CAMERA",),
    "SMS sending": ("SEND_SMS",),
    "Location lookup": ("ACCESS_COARSE_LOCATION", "ACCESS_FINE_LOCATION"),
}


def assess_code_context(scan, description, scorer, permissions):
    categories = list(scan["call_counts"])
    model_scores = {}
    if description.strip() and scorer is not None and categories:
        _, _, tokenizer, session = scorer
        examples = [CAPABILITY_EXAMPLES[category] for category in categories]
        vectors = encode([description, *examples, *BASELINE_EXAMPLES], tokenizer, session)
        similarities = vectors[1:] @ vectors[0]
        baseline = max(similarities[len(categories):])
        model_scores = dict(zip(categories, similarities[:len(categories)] - baseline))

    context = []
    for category in categories:
        margin = float(model_scores[category]) if category in model_scores else None
        alignment = "Unavailable" if margin is None else "Weak" if margin < 0.08 else "Stronger"
        expected_permissions = MANIFEST_PERMISSIONS.get(category, ())
        manifest_note = None
        if expected_permissions and not any(f"android.permission.{name}" in permissions for name in expected_permissions):
            manifest_note = f'No manifest declaration for {" or ".join(expected_permissions)}'
        review_note = "can load additional DEX code at runtime" if category == "Dynamic DEX loading" else None
        context.append({
            "category": category,
            "call_sites": scan["call_counts"][category],
            "description_alignment": alignment,
            "similarity_margin": round(margin, 3) if margin is not None else None,
            "manifest_note": manifest_note,
            "review_note": review_note,
            "needs_review": alignment != "Stronger" or bool(manifest_note or review_note),
        })
    return {**scan, "model": "MiniLM cosine similarity against capability examples", "context": context}
