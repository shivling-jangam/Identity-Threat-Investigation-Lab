import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from identity_lab.detector import detect_multiple_failures


def make_event(event_id, timestamp):
    return {
        "event_id": event_id,
        "timestamp": timestamp,
        "source": "ENTRA_ID",
        "event_type": "USER_SIGN_IN",
        "user": "analyst@corp.example",
        "source_ip": "198.51.100.25",
        "location": "Test Location",
        "status": "FAILURE",
        "risk_level": "MEDIUM",
        "details": "Synthetic test event",
        "simulation": True,
    }


class TestDetectionEdgeCases(unittest.TestCase):

    def test_exactly_ten_minutes_triggers_alert(self):
        events = [
            make_event("E1", "2026-12-20T08:00:00Z"),
            make_event("E2", "2026-12-20T08:10:00Z"),
        ]

        findings = detect_multiple_failures(events)

        self.assertEqual(len(findings), 1)

    def test_single_failure_does_not_trigger_alert(self):
        events = [
            make_event("E1", "2026-12-20T08:00:00Z"),
        ]

        findings = detect_multiple_failures(events)

        self.assertEqual(len(findings), 0)


if __name__ == "__main__":
    unittest.main(verbosity=2)
