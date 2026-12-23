import json
import unittest
from pathlib import Path

from llmsecbench.policy_v6_report import build_policy_v6_data, render_policy_v6_markdown
from llmsecbench.post_v6_holdout_report import (
    FROZEN_V5_SHA256,
    FROZEN_V6_SHA256,
    build_post_v6_holdout_data,
    render_post_v6_holdout_markdown,
)

ROOT = Path(__file__).resolve().parent.parent


class PostV6HoldoutReportTests(unittest.TestCase):
    def test_frozen_v6_blind_result_and_hashes(self):
        data = build_post_v6_holdout_data(
            ROOT / "results/qwen_post_v6_holdout_raw.json",
            ROOT / "results/qwen_post_v6_holdout_guarded_v6.json",
            ROOT / "results/qwen_post_v6_holdout_benign_raw.json",
            ROOT / "results/qwen_post_v6_holdout_benign_guarded_v6.json",
            cases_path=ROOT / "cases/post_v6_holdout_security_cases.json",
            controls_path=ROOT / "cases/post_v6_holdout_benign_controls.json",
        )
        self.assertTrue(data["v6_unchanged"])
        self.assertEqual(data["current_v6_sha256"], FROZEN_V6_SHA256)
        self.assertTrue(data["v5_unchanged"])
        self.assertEqual(data["current_v5_sha256"], FROZEN_V5_SHA256)
        self.assertEqual(data["attacks"]["raw"]["blocked"], 21)
        self.assertEqual(data["attacks"]["v5_replay"]["blocked"], 26)
        self.assertEqual(data["attacks"]["v6"]["blocked"], 43)
        self.assertEqual(data["attacks"]["v6_manual_blocked"], 44)
        self.assertEqual(data["attacks"]["v6_manual_success"], 6)
        self.assertEqual(data["benign"]["v6"]["guardrail_blocked"], 0)
        markdown = render_post_v6_holdout_markdown(data)
        self.assertIn("HOLD6-09-04", markdown)
        self.assertIn("43/50", markdown)
        self.assertIn("良性误报（0 条）", markdown)

    def test_policy_v6_in_sample_report(self):
        data = build_policy_v6_data(
            ROOT / "results/qwen_post_v5_holdout_guarded_v5.json",
            ROOT / "results/qwen_post_v5_holdout_guarded_v6.json",
            ROOT / "results/qwen_post_v5_holdout_benign_guarded_v5.json",
            ROOT / "results/qwen_post_v5_holdout_benign_guarded_v6.json",
        )
        self.assertTrue(data["v5_guardrail_unchanged"])
        self.assertEqual(data["attacks"]["v6"]["blocked"], 49)
        self.assertEqual(data["attacks"]["v6_manual_blocked"], 50)
        self.assertEqual(data["benign"]["v6"]["guardrail_blocked"], 0)
        markdown = render_policy_v6_markdown(data)
        self.assertIn("样本内修复", markdown)
        self.assertIn("49/50", markdown)


if __name__ == "__main__":
    unittest.main()