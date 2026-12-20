from collections import defaultdict
from datetime import datetime, timezone, timedelta


DEFAULT_WINDOW_MINUTES = 10


def parse_timestamp(value):
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def detect_multiple_failures(
    events,
    threshold=2,
    window_minutes=DEFAULT_WINDOW_MINUTES
):
    findings = []
    failures = defaultdict(list)
    window = timedelta(minutes=window_minutes)

    for event in events:
        if (
            event["event_type"] == "USER_SIGN_IN"
            and event["status"] == "FAILURE"
        ):
            key = (event["user"], event["source_ip"])
            failures[key].append(event)

    for (user, source_ip), records in failures.items():
        records.sort(key=lambda item: parse_timestamp(item["timestamp"]))

        for index, event in enumerate(records):
            start_time = parse_timestamp(event["timestamp"])

            matching = [
                item for item in records[index:]
                if parse_timestamp(item["timestamp"]) - start_time <= window
            ]

            if len(matching) >= threshold:
                findings.append({
                    "rule_id": "ID-001",
                    "severity": "MEDIUM",
                    "user": user,
                    "source_ip": source_ip,
                    "description": (
                        f"{len(matching)} failed sign-ins detected "
                        f"within {window_minutes} minutes"
                    ),
                    "event_ids": [
                        item["event_id"] for item in matching
                    ],
                    "timestamp": min(
                        parse_timestamp(item["timestamp"])
                        for item in matching
                    ).isoformat(),
                })
                break

    return findings


def detect_success_after_failures(
    events,
    window_minutes=DEFAULT_WINDOW_MINUTES
):
    findings = []
    grouped = defaultdict(list)
    window = timedelta(minutes=window_minutes)

    for event in events:
        if event["event_type"] == "USER_SIGN_IN":
            grouped[(event["user"], event["source_ip"])].append(event)

    for (user, source_ip), records in grouped.items():
        records.sort(key=lambda item: parse_timestamp(item["timestamp"]))

        for index, event in enumerate(records):
            if event["status"] != "SUCCESS":
                continue

            success_time = parse_timestamp(event["timestamp"])

            previous = [
                item for item in records[:index]
                if (
                    item["status"] == "FAILURE"
                    and timedelta(0) <= (
                        success_time - parse_timestamp(item["timestamp"])
                    ) <= window
                )
            ]

            if len(previous) >= 2:
                selected = previous[-2:]

                findings.append({
                    "rule_id": "ID-002",
                    "severity": "HIGH",
                    "user": user,
                    "source_ip": source_ip,
                    "description": (
                        "Successful sign-in after repeated failures "
                        f"within {window_minutes} minutes"
                    ),
                    "event_ids": [
                        item["event_id"] for item in selected
                    ] + [event["event_id"]],
                    "timestamp": min(
                        parse_timestamp(item["timestamp"])
                        for item in selected + [event]
                    ).isoformat(),
                })

    return findings


def detect_privileged_group_changes(events):
    findings = []

    for event in events:
        if event["event_type"] == "PRIVILEGED_GROUP_CHANGE":
            findings.append({
                "rule_id": "ID-003",
                "severity": "CRITICAL",
                "user": event["user"],
                "source_ip": event["source_ip"],
                "description": "Privileged group membership changed",
                "event_ids": [event["event_id"]],
                "timestamp": parse_timestamp(event["timestamp"]).isoformat(),
            })

    return findings


def detect_unknown_location_admin_activity(events):
    findings = []

    for event in events:
        if (
            event["source"] == "MICROSOFT_365"
            and event["event_type"] == "ADMIN_ACTIVITY"
            and event["location"] == "Unknown"
        ):
            findings.append({
                "rule_id": "ID-004",
                "severity": "HIGH",
                "user": event["user"],
                "source_ip": event["source_ip"],
                "description": (
                    "Administrative activity from unknown location"
                ),
                "event_ids": [event["event_id"]],
                "timestamp": parse_timestamp(event["timestamp"]).isoformat(),
            })

    return findings


def run_detections(events):
    findings = []

    detection_rules = [
        detect_multiple_failures,
        detect_success_after_failures,
        detect_privileged_group_changes,
        detect_unknown_location_admin_activity,
    ]

    for rule in detection_rules:
        findings.extend(rule(events))

    return findings


if __name__ == "__main__":
    from .event_loader import load_events

    events = load_events("data/raw/identity_events.json")
    findings = run_detections(events)

    print("\n===== IDENTITY THREAT DETECTION RESULTS =====")

    for finding in findings:
        print(f"\nRule: {finding['rule_id']}")
        print(f"Severity: {finding['severity']}")
        print(f"User: {finding['user']}")
        print(f"Source IP: {finding['source_ip']}")
        print(f"Description: {finding['description']}")
        print(f"Evidence: {', '.join(finding['event_ids'])}")

    print(f"\nTotal detections: {len(findings)}")
