import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from identity_lab.event_loader import load_events
from identity_lab.detector import run_detections
from identity_lab.correlator import correlate_findings


class TestIdentityCorrelation(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        events = load_events("data/raw/identity_events.json")
        findings = run_detections(events)
        cls.cases = correlate_findings(findings)

    def test_three_investigation_cases_created(self):
        self.assertEqual(len(self.cases), 3)

    def test_multiple_alerts_correlated(self):
        case = next(
            item for item in self.cases
            if item["user"] == "finance.user@corp.example"
        )
        self.assertEqual(case["alert_count"], 2)
        self.assertEqual(case["severity"], "HIGH")

    def test_critical_case_contains_privileged_change(self):
        case = next(
            item for item in self.cases
            if item["user"] == "temp.admin"
        )
        self.assertEqual(case["severity"], "CRITICAL")
        self.assertIn("ID-1006", case["evidence_event_ids"])

    def test_all_cases_start_open(self):
        for case in self.cases:
            self.assertEqual(case["status"], "OPEN")


if __name__ == "__main__":
    unittest.main(verbosity=2)
