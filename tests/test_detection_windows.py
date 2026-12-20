import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from identity_lab.detector import (
    detect_multiple_failures,
    detect_success_after_failures,
)


def make_event(event_id, timestamp, status):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "source": "ENTRA_ID",
        "event_type": "USER_SIGN_IN",
        "user": "analyst@corp.example",
        "source_ip": "198.51.100.25",
        "location": "Test Location",
        "status": status,
        "risk_level": "MEDIUM",
        "details": "Synthetic test event",
        "simulation": True,
    }


class TestDetectionWindows(unittest.TestCase):

    def test_failures_within_ten_minutes_trigger_alert(self):
        events = [
            make_event("E1", "2026-12-20T08:00:00Z", "FAILURE"),
            make_event("E2", "2026-12-20T08:05:00Z", "FAILURE"),
        ]

        findings = detect_multiple_failures(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "ID-001")

    def test_failures_outside_ten_minutes_do_not_trigger_alert(self):
        events = [
            make_event("E1", "2026-12-20T08:00:00Z", "FAILURE"),
            make_event("E2", "2026-12-20T08:15:00Z", "FAILURE"),
        ]

        findings = detect_multiple_failures(events)

        self.assertEqual(len(findings), 0)

    def test_success_after_recent_failures_triggers_alert(self):
        events = [
            make_event("E1", "2026-12-20T08:00:00Z", "FAILURE"),
            make_event("E2", "2026-12-20T08:03:00Z", "FAILURE"),
            make_event("E3", "2026-12-20T08:06:00Z", "SUCCESS"),
        ]

        findings = detect_success_after_failures(events)

        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0]["rule_id"], "ID-002")
        self.assertEqual(
            findings[0]["event_ids"],
            ["E1", "E2", "E3"]
        )

    def test_old_failures_do_not_trigger_success_alert(self):
        events = [
            make_event("E1", "2026-12-20T08:00:00Z", "FAILURE"),
            make_event("E2", "2026-12-20T08:05:00Z", "FAILURE"),
            make_event("E3", "2026-12-20T08:20:00Z", "SUCCESS"),
        ]

        findings = detect_success_after_failures(events)

        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
