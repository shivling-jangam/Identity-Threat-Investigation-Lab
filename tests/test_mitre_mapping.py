import unittest

from identity_lab.mitre_mapping import enrich_findings


class TestMitreMapping(unittest.TestCase):

    def make_finding(self, rule_id):
        return {
            "rule_id": rule_id,
            "user": "test@corp.example",
            "source_ip": "198.51.100.25",
            "severity": "HIGH",
            "event_ids": ["EVENT-001"],
        }

    def test_brute_force_mapping(self):
        result = enrich_findings([self.make_finding("ID-001")])
        self.assertEqual(result[0]["mitre"]["technique_id"], "T1110")

    def test_valid_accounts_mapping(self):
        result = enrich_findings([self.make_finding("ID-002")])
        self.assertEqual(result[0]["mitre"]["technique_id"], "T1078")

    def test_account_manipulation_mapping(self):
        result = enrich_findings([self.make_finding("ID-003")])
        self.assertEqual(result[0]["mitre"]["technique_id"], "T1098")

    def test_unknown_location_rule_remains_unmapped(self):
        result = enrich_findings([self.make_finding("ID-004")])
        self.assertEqual(result[0]["mitre"]["technique_id"], "UNMAPPED")
        self.assertEqual(result[0]["mitre"]["confidence"], "NONE")

    def test_original_finding_fields_are_preserved(self):
        finding = self.make_finding("ID-004")
        result = enrich_findings([finding])

        self.assertEqual(result[0]["event_ids"], ["EVENT-001"])
        self.assertEqual(result[0]["rule_id"], "ID-004")


if __name__ == "__main__":
    unittest.main(verbosity=2)
