import sys
import os
import json
import unittest
import tempfile
from pathlib import Path
from unittest.mock import patch

PROJECT_ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(PROJECT_ROOT / "src"))

from identity_lab.event_loader import load_events
from identity_lab import report_generator


class TestReportGeneration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        cls.events = load_events(
            str(PROJECT_ROOT / "data/raw/identity_events.json")
        )

    def setUp(self):
        self.temp_dir = tempfile.TemporaryDirectory()
        self.original_directory = os.getcwd()
        os.chdir(self.temp_dir.name)

        self.loader_patch = patch.object(
            report_generator,
            "load_events",
            return_value=self.events
        )
        self.loader_patch.start()

        report_generator.generate_reports()

        self.report_dir = Path("reports")

    def tearDown(self):
        self.loader_patch.stop()
        os.chdir(self.original_directory)
        self.temp_dir.cleanup()

    def test_three_reports_generated(self):
        reports = list(self.report_dir.glob("IDENTITY-*.json"))
        self.assertEqual(len(reports), 3)

    def test_critical_report_contains_correct_evidence(self):
        report_path = self.report_dir / "IDENTITY-0002.json"

        with report_path.open(encoding="utf-8") as file:
            report = json.load(file)

        self.assertEqual(report["case"]["severity"], "CRITICAL")
        self.assertEqual(report["case"]["user"], "temp.admin")
        self.assertIn(
            "ID-1006",
            report["case"]["evidence_event_ids"]
        )

    def test_report_classification_is_synthetic(self):
        report_path = self.report_dir / "IDENTITY-0002.json"

        with report_path.open(encoding="utf-8") as file:
            report = json.load(file)

        self.assertEqual(
            report["data_classification"],
            "SYNTHETIC_LAB_DATA"
        )
        self.assertIn("simulated", report["disclaimer"])

    def test_report_contains_investigation_recommendations(self):
        report_path = self.report_dir / "IDENTITY-0002.json"

        with report_path.open(encoding="utf-8") as file:
            report = json.load(file)

        self.assertGreater(len(report["recommendations"]), 0)
        self.assertEqual(len(report["evidence"]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
