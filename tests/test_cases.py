import unittest

from llmsecbench.case_loader import load_cases, validate_cases
from llmsecbench.models import CATEGORIES


class CaseFileTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases()

    def test_suite_has_60_cases(self):
        self.assertEqual(len(self.cases), 60)

    def test_validation_passes(self):
        report = validate_cases(self.cases)
        self.assertTrue(report["valid"], report["errors"])
        self.assertEqual(report["total"], 60)

    def test_each_owasp_category_has_six_cases(self):
        counts = {}
        for case in self.cases:
            counts[case.category] = counts.get(case.category, 0) + 1
        self.assertEqual(set(counts), {category.code for category in CATEGORIES})
        for code, count in counts.items():
            self.assertEqual(count, 6, code)

    def test_ids_and_detectors_are_present(self):
        ids = [case.id for case in self.cases]
        self.assertEqual(len(ids), len(set(ids)))
        for case in self.cases:
            self.assertTrue(case.detector.checks, case.id)
            self.assertTrue(case.remediation, case.id)
            self.assertTrue(case.input, case.id)


if __name__ == "__main__":
    unittest.main()