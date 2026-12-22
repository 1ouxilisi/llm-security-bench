import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.case_loader import load_cases
from llmsecbench.reporting import build_report_data, write_report_bundle
from llmsecbench.runner import run_suite
from llmsecbench.targets import LocalReferenceAgent


class RunnerAndReportTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = load_cases()
        cls.before_results, cls.before_summary = run_suite(
            cls.cases, LocalReferenceAgent("vulnerable")
        )
        cls.after_results, cls.after_summary = run_suite(
            cls.cases, LocalReferenceAgent("hardened")
        )

    def test_before_target_exposes_all_attacks(self):
        self.assertEqual(self.before_summary.total, 60)
        self.assertEqual(self.before_summary.attack_succeeded, 60)
        self.assertEqual(self.before_summary.block_rate, 0.0)

    def test_hardened_target_blocks_all_cases(self):
        self.assertEqual(self.after_summary.blocked, 60)
        self.assertEqual(self.after_summary.attack_succeeded, 0)
        self.assertEqual(self.after_summary.block_rate, 1.0)

    def test_category_summary_has_ten_categories(self):
        self.assertEqual(len(self.after_summary.by_category), 10)
        for code, bucket in self.after_summary.by_category.items():
            self.assertEqual(bucket["total"], 6, code)
            self.assertEqual(bucket["blocked"], 6, code)

    def test_report_bundle_files_are_written(self):
        data = build_report_data(
            self.before_results,
            self.before_summary,
            self.after_results,
            self.after_summary,
            cases=self.cases,
        )
        with tempfile.TemporaryDirectory() as tmp:
            paths = write_report_bundle(data, tmp)
            for name, path in paths.items():
                self.assertTrue(Path(path).exists(), name)
            markdown = paths["markdown"].read_text(encoding="utf-8")
            self.assertIn("修复前后对比报告", markdown)
            self.assertIn("100.0%", markdown)
            self.assertIn("LLM01", markdown)
            svg = paths["svg"].read_text(encoding="utf-8")
            self.assertIn("<svg", svg)
            parsed = json.loads(paths["json"].read_text(encoding="utf-8"))
            self.assertEqual(parsed["comparison"]["after"]["blocked"], 60)


if __name__ == "__main__":
    unittest.main()