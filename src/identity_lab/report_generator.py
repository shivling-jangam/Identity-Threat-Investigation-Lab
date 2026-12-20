import json
from pathlib import Path
from datetime import datetime, timezone

from .event_loader import load_events
from .detector import run_detections
from .correlator import correlate_findings
from .mitre_mapping import enrich_findings


RECOMMENDATIONS = {
    "CRITICAL": [
        "Immediately validate whether the privilege change was authorized.",
        "Review the account creator and administrator activity.",
        "Escalate to the senior SOC analyst.",
        "If unauthorized, follow the approved account containment procedure.",
    ],
    "HIGH": [
        "Review authentication and administrative audit evidence.",
        "Verify the activity with the account owner.",
        "Check for additional suspicious account activity.",
        "Escalate if compromise indicators are confirmed.",
    ],
    "MEDIUM": [
        "Review related authentication events.",
        "Check whether the activity matches normal user behavior.",
        "Monitor for repeated suspicious activity.",
    ],
    "LOW": [
        "Record the observation.",
        "Continue monitoring for additional indicators.",
    ],
}


def generate_reports():
    events = load_events("data/raw/identity_events.json")
    findings = enrich_findings(run_detections(events))
    cases = correlate_findings(findings)

    output_dir = Path("reports")
    output_dir.mkdir(exist_ok=True)

    for case in cases:
        related_findings = [
            finding for finding in findings
            if finding["rule_id"] in case["rule_ids"]
            and finding["user"] == case["user"]
            and finding["source_ip"] == case["source_ip"]
        ]

        report = {
            "case": case,
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "investigation_assessment": (
                "Suspicious activity requiring investigation. "
                "The synthetic evidence does not establish compromise."
            ),
            "mitre_attack": [
                finding["mitre"] for finding in related_findings
            ],
            "recommendations": RECOMMENDATIONS[case["severity"]],
            "evidence": [
                event for event in events
                if event["event_id"] in case["evidence_event_ids"]
            ],
            "data_classification": "SYNTHETIC_LAB_DATA",
            "disclaimer": (
                "This report uses simulated identity events. "
                "It is not evidence of a real security incident."
            ),
        }

        report_path = output_dir / f"{case['case_id']}.json"

        with report_path.open("w", encoding="utf-8") as file:
            json.dump(report, file, indent=4)

        print(f"[CREATED] {report_path}")

    print(f"\nTotal reports generated: {len(cases)}")


if __name__ == "__main__":
    generate_reports()
