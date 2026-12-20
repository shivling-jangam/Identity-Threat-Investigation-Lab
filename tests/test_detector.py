import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from identity_lab.event_loader import load_events
from identity_lab.detector import run_detections


class TestIdentityDetections(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.events = load_events("data/raw/identity_events.json")
        cls.findings = run_detections(cls.events)

    def test_all_events_loaded(self):
        self.assertEqual(len(self.events), 7)

    def test_four_detection_rules_triggered(self):
        self.assertEqual(len(self.findings), 4)

    def test_all_expected_rules_detected(self):
        rule_ids = {finding["rule_id"] for finding in self.findings}

        self.assertEqual(
            rule_ids,
            {"ID-001", "ID-002", "ID-003", "ID-004"}
        )

    def test_privileged_group_change_is_critical(self):
        finding = next(
            item for item in self.findings
            if item["rule_id"] == "ID-003"
        )

        self.assertEqual(finding["severity"], "CRITICAL")
        self.assertIn("ID-1006", finding["event_ids"])

    def test_success_after_failures_is_detected(self):
        finding = next(
            item for item in self.findings
            if item["rule_id"] == "ID-002"
        )

        self.assertEqual(finding["severity"], "HIGH")
        self.assertEqual(
            finding["event_ids"],
            ["ID-1002", "ID-1003", "ID-1004"]
        )


if __name__ == "__main__":
    unittest.main(verbosity=2)
