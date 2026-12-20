from collections import defaultdict
from datetime import datetime, timezone, timedelta

from .detector import run_detections


DEFAULT_CORRELATION_WINDOW_MINUTES = 10

SEVERITY_RANK = {
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
    "CRITICAL": 4,
}


def parse_finding_timestamp(value):
    timestamp = datetime.fromisoformat(value.replace("Z", "+00:00"))

    if timestamp.tzinfo is None:
        timestamp = timestamp.replace(tzinfo=timezone.utc)

    return timestamp.astimezone(timezone.utc)


def correlate_findings(
    findings,
    window_minutes=DEFAULT_CORRELATION_WINDOW_MINUTES,
):
    if window_minutes <= 0:
        raise ValueError("Correlation window must be greater than zero.")

    grouped = defaultdict(list)

    for finding in findings:
        if "timestamp" not in finding:
            raise ValueError(
                f"Finding {finding.get('rule_id', 'UNKNOWN')} "
                "is missing its timestamp."
            )

        timestamp = parse_finding_timestamp(finding["timestamp"])

        grouped[(finding["user"], finding["source_ip"])].append(
            (timestamp, finding)
        )

    case_groups = []
    window = timedelta(minutes=window_minutes)

    for (user, source_ip), records in grouped.items():
        records.sort(key=lambda item: item[0])

        clusters = []
        current_cluster = []
        cluster_start = None

        for timestamp, finding in records:
            if (
                not current_cluster
                or timestamp - cluster_start <= window
            ):
                if not current_cluster:
                    cluster_start = timestamp

                current_cluster.append((timestamp, finding))
            else:
                clusters.append(current_cluster)
                current_cluster = [(timestamp, finding)]
                cluster_start = timestamp

        if current_cluster:
            clusters.append(current_cluster)

        for cluster in clusters:
            timestamps = [item[0] for item in cluster]
            related_findings = [item[1] for item in cluster]

            highest_severity = max(
                (
                    finding["severity"]
                    for finding in related_findings
                ),
                key=lambda severity: SEVERITY_RANK[severity],
            )

            case_groups.append({
                "user": user,
                "source_ip": source_ip,
                "severity": highest_severity,
                "alert_count": len(related_findings),
                "rule_ids": sorted({
                    finding["rule_id"]
                    for finding in related_findings
                }),
                "evidence_event_ids": sorted({
                    event_id
                    for finding in related_findings
                    for event_id in finding["event_ids"]
                }),
                "first_alert_at": min(timestamps).isoformat(),
                "last_alert_at": max(timestamps).isoformat(),
                "status": "OPEN",
            })

    case_groups.sort(
        key=lambda case: (
            case["first_alert_at"],
            case["user"],
            case["source_ip"],
        )
    )

    for index, case in enumerate(case_groups, start=1):
        case["case_id"] = f"IDENTITY-{index:04d}"

    return case_groups


if __name__ == "__main__":
    from .event_loader import load_events

    events = load_events("data/raw/identity_events.json")
    findings = run_detections(events)
    cases = correlate_findings(findings)

    print("\n===== SOC IDENTITY INVESTIGATION CASES =====")

    for case in cases:
        print(f"\nCase ID: {case['case_id']}")
        print(f"User: {case['user']}")
        print(f"Source IP: {case['source_ip']}")
        print(f"Severity: {case['severity']}")
        print(f"Related alerts: {case['alert_count']}")
        print(f"Detection rules: {', '.join(case['rule_ids'])}")
        print(f"Evidence: {', '.join(case['evidence_event_ids'])}")
        print(f"First alert: {case['first_alert_at']}")
        print(f"Last alert: {case['last_alert_at']}")
        print(f"Status: {case['status']}")

    print(f"\nTotal investigation cases: {len(cases)}")
