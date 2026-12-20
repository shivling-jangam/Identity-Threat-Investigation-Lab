MITRE_MAPPING = {
    "ID-001": {
        "technique_id": "T1110",
        "technique_name": "Brute Force",
        "tactic": "Credential Access",
        "confidence": "LOW",
        "rationale": "Multiple failed sign-ins are consistent with password guessing, but do not independently prove brute-force activity.",
    },
    "ID-002": {
        "technique_id": "T1078",
        "technique_name": "Valid Accounts",
        "tactic": "Initial Access",
        "confidence": "LOW",
        "rationale": "A successful sign-in after repeated failures may indicate valid-account abuse. Further investigation is required.",
    },
    "ID-003": {
        "technique_id": "T1098",
        "technique_name": "Account Manipulation",
        "tactic": "Persistence",
        "confidence": "MEDIUM",
        "rationale": "The event records a user being added to a privileged group. Confirm the account, authorization, and audit context.",
    },
}


def enrich_findings(findings):
    enriched = []

    for finding in findings:
        mapping = MITRE_MAPPING.get(finding["rule_id"])

        if mapping is None:
            mapping = {
                "technique_id": "UNMAPPED",
                "technique_name": "Requires investigation",
                "tactic": "Unclassified",
                "confidence": "NONE",
                "rationale": (
                    "Available evidence is insufficient for a reliable "
                    "MITRE ATT&CK technique mapping."
                ),
            }

        enriched.append({
            **finding,
            "mitre": mapping,
        })

    return enriched


if __name__ == "__main__":
    from .event_loader import load_events
    from .detector import run_detections

    events = load_events("data/raw/identity_events.json")
    findings = enrich_findings(run_detections(events))

    print("\n===== MITRE ATT&CK INVESTIGATION MAPPING =====")

    for finding in findings:
        mitre = finding["mitre"]

        print(f"\nRule: {finding['rule_id']}")
        print(
            f"Technique: {mitre['technique_id']} - "
            f"{mitre['technique_name']}"
        )
        print(f"Tactic: {mitre['tactic']}")
        print(f"Confidence: {mitre['confidence']}")
        print(f"Rationale: {mitre['rationale']}")
        print(f"Evidence: {', '.join(finding['event_ids'])}")
