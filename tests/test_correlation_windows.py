import unittest

from identity_lab.correlator import correlate_findings


def make_finding(rule_id, timestamp, severity="HIGH"):
    return {
        "rule_id": rule_id,
        "timestamp": timestamp,
        "user": "analyst@corp.example",
        "source_ip": "198.51.100.25",
        "severity": severity,
        "event_ids": [f"EVENT-{rule_id}"],
    }


class TestCorrelationWindows(unittest.TestCase):

    def test_findings_within_ten_minutes_form_one_case(self):
        findings = [
            make_finding("ID-001", "2026-12-20T08:00:00Z"),
            make_finding("ID-002", "2026-12-20T08:08:00Z"),
        ]

        cases = correlate_findings(findings)

        self.assertEqual(len(cases), 1)
        self.assertEqual(cases[0]["alert_count"], 2)

    def test_findings_outside_ten_minutes_form_separate_cases(self):
        findings = [
            make_finding("ID-001", "2026-12-20T08:00:00Z"),
            make_finding("ID-002", "2026-12-20T08:11:00Z"),
        ]

        cases = correlate_findings(findings)

        self.assertEqual(len(cases), 2)

    def test_exactly_ten_minutes_forms_one_case(self):
        findings = [
            make_finding("ID-001", "2026-12-20T08:00:00Z"),
            make_finding("ID-002", "2026-12-20T08:10:00Z"),
        ]

        cases = correlate_findings(findings)

        self.assertEqual(len(cases), 1)

    def test_zero_minute_window_is_rejected(self):
        with self.assertRaises(ValueError):
            correlate_findings([], window_minutes=0)

    def test_negative_window_is_rejected(self):
        with self.assertRaises(ValueError):
            correlate_findings([], window_minutes=-5)

    def test_missing_timestamp_is_rejected(self):
        finding = make_finding("ID-001", "2026-12-20T08:00:00Z")
        del finding["timestamp"]

        with self.assertRaises(ValueError):
            correlate_findings([finding])


if __name__ == "__main__":
    unittest.main(verbosity=2)
