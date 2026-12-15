"""Train and apply a Random Forest to permission prompt event logs."""

import json
import random

from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split

from permission_scoring import normalize_permission


def inspect_events(events):
    if not isinstance(events, list) or not 1 <= len(events) <= 10_000:
        raise ValueError("Provide a JSON array of 1 to 10,000 events.")
    states = {}
    previous_time = -1
    denials = longest_streak = 0
    retries = []
    for event in events:
        if not isinstance(event, dict):
            raise ValueError("Each event must be a JSON object.")
        time = event.get("time")
        permission = event.get("permission")
        decision = event.get("decision")
        if (
            type(time) not in (int, float) or not 0 <= time <= 1e12
            or time < previous_time or not isinstance(permission, str)
            or not normalize_permission(permission) or decision not in ("denied", "granted")
        ):
            raise ValueError("Use ordered times in seconds, a permission, and a denied or granted decision.")
        previous_time = time
        permission = normalize_permission(permission)
        last_denial, streak = states.get(permission, (None, 0))
        if last_denial is not None:
            retries.append({
                "permission": permission,
                "denied_at": last_denial,
                "retried_at": time,
                "seconds_after_denial": time - last_denial,
                "decision": decision,
                "retry_in_chain": streak,
            })
        if decision == "denied":
            denials += 1
            streak += 1
            longest_streak = max(longest_streak, streak)
            states[permission] = (time, streak)
        else:
            states.pop(permission, None)
    features = {
        "denials": denials,
        "retries_after_denial": len(retries),
        "retries_within_30_seconds": sum(item["seconds_after_denial"] <= 30 for item in retries),
        "longest_denial_streak": longest_streak,
    }
    return features, retries


def simulate_log(rng, persistent):
    events = []
    for permission in ("CAMERA", "RECORD_AUDIO", "READ_CONTACTS"):
        time = rng.randrange(60)
        prompt_count = rng.randint(1, 6) if persistent else rng.randint(1, 3)
        for _ in range(prompt_count):
            decision = "denied" if rng.random() < (0.75 if persistent else 0.5) else "granted"
            events.append({"time": time, "permission": permission, "decision": decision})
            if decision == "granted":
                break
            time += rng.randint(2, 90) if persistent else rng.randint(20, 480)
    return sorted(events, key=lambda event: event["time"])


def train_retry_model():
    rng = random.Random(42)
    labels = [index % 2 for index in range(1200)]
    features = [list(inspect_events(simulate_log(rng, label))[0].values()) for label in labels]
    train_x, test_x, train_y, test_y = train_test_split(
        features, labels, test_size=0.25, stratify=labels, random_state=42,
    )
    model = RandomForestClassifier(n_estimators=100, min_samples_leaf=5, random_state=42)
    model.fit(train_x, train_y)
    return model, model.score(test_x, test_y)


def analyze_log(raw, model):
    if len(raw) > 1_000_000:
        raise ValueError("The event log exceeds 1 million characters.")
    features, retries = inspect_events(json.loads(raw))
    probability = float(model.predict_proba([list(features.values())])[0, 1])
    # The simulated classes overlap. Require an observed retry before flagging.
    flagged = features["retries_after_denial"] > 0 and probability >= 0.5
    return {
        **features,
        "retry_events": retries,
        "repeated_after_denial": any(item["retry_in_chain"] >= 2 for item in retries),
        "persistent_retry_probability": probability,
        "flagged": bool(flagged),
    }


if __name__ == "__main__":
    _, accuracy = train_retry_model()
    print(f"Held-out accuracy on 300 simulated logs: {accuracy:.1%}")
