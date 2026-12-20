import json
import hashlib
from pathlib import Path

REQUIRED_FIELDS = {
    "event_id",
    "timestamp",
    "source",
    "event_type",
    "user",
    "source_ip",
    "location",
    "status",
    "risk_level",
    "details",
    "simulation",
}


def calculate_sha256(file_path):
    sha256 = hashlib.sha256()

    with open(file_path, "rb") as file:
        for chunk in iter(lambda: file.read(4096), b""):
            sha256.update(chunk)

    return sha256.hexdigest()


def load_events(file_path):
    path = Path(file_path)

    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    with path.open("r", encoding="utf-8") as file:
        events = json.load(file)

    if not isinstance(events, list):
        raise ValueError("Dataset must contain a JSON list.")

    valid_events = []

    for index, event in enumerate(events, start=1):
        if not isinstance(event, dict):
            print(f"[INVALID] Record {index}: Expected an object.")
            continue

        missing_fields = REQUIRED_FIELDS - event.keys()

        if missing_fields:
            print(
                f"[INVALID] Record {index}: Missing "
                f"{', '.join(sorted(missing_fields))}"
            )
            continue

        valid_events.append(event)

    return valid_events


if __name__ == "__main__":
    dataset = Path("data/raw/identity_events.json")

    events = load_events(dataset)
    evidence_hash = calculate_sha256(dataset)

    print("\n===== IDENTITY EVENT LOADER =====")
    print(f"Total valid events: {len(events)}")
    print(f"Evidence SHA256: {evidence_hash}")
    print("\nEvent sources:")

    for source in sorted({event["source"] for event in events}):
        count = sum(event["source"] == source for event in events)
        print(f"{source}: {count}")
