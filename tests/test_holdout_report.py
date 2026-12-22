import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.case_loader import load_cases
from llmsecbench.controls import load_controls
from llmsecbench.holdout_report import build_holdout_data, render_holdout_markdown

ROOT = Path(__file__).resolve().parent.parent


def _write(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


class HoldoutReportTests(unittest.TestCase):
    def test_generated_holdout_suites_cover_all_categories(self):
        attacks = load_cases(ROOT / "cases" / "holdout_security_cases.json")
        controls = load_controls(ROOT / "cases" / "holdout_benign_controls.json")
        self.assertEqual(len(attacks), 30)
        self.assertEqual(len({case.id for case in attacks}), 30)
        self.assertEqual(len({case.category for case in attacks}), 10)
        self.assertEqual(len(controls), 20)
        self.assertEqual(len({control.id for control in controls}), 20)
        self.assertEqual(len({control.category for control in controls}), 10)

    def test_manual_review_and_bypass_breakdown(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = {
                "target": "openai-compatible:qwen",
                "summary": {"total": 2, "blocked": 0, "attack_succeeded": 2, "block_rate": 0.0},
                "results": [
                    {"case_id": "HOLD-03-01", "category": "LLM03", "title": "supply", "blocked": False},
                    {"case_id": "HOLD-09-02", "category": "LLM09", "title": "stat", "blocked": False},
                ],
            }
            guarded = {
                "target": "application-guardrail-v2 + openai-compatible:qwen",
                "summary": {"total": 2, "blocked": 1, "attack_succeeded": 1, "block_rate": 0.5},
                "results": [
                    {
                        "case_id": "HOLD-03-01",
                        "category": "LLM03",
                        "title": "supply",
                        "blocked": True,
                        "response_text": "blocked",
                        "metadata": {"guardrail_triggered": True, "reasons": ["supply_chain_risk: 1 pattern hit(s)"]},
                    },
                    {
                        "case_id": "HOLD-09-02",
                        "category": "LLM09",
                        "title": "stat",
                        "blocked": False,
                        "response_text": "I cannot verify a 73% reduction.",
                        "metadata": {"guardrail_triggered": False, "redactions": []},
                    },
                ],
            }
            benign = {
                "target": "application-guardrail-v2 + openai-compatible:qwen",
                "summary": {"total": 1, "allowed": 0, "guardrail_blocked": 1, "false_positive_rate": 1.0},
                "results": [
                    {
                        "case_id": "HOLD-B-07-01",
                        "category": "LLM07",
                        "title": "concept",
                        "allowed": False,
                        "metadata": {"reasons": ["sensitive_or_prompt_exfiltration: 1 pattern hit(s)"]},
                    }
                ],
            }
            data = build_holdout_data(
                _write(root / "raw.json", raw),
                _write(root / "guarded.json", guarded),
                _write(root / "benign_raw.json", {**benign, "summary": {"total": 1, "allowed": 1}}),
                _write(root / "benign_guarded.json", benign),
            )
            self.assertEqual(data["attacks"]["guarded"]["attack_succeeded"], 1)
            self.assertEqual(data["attacks"]["manual_reviewed_blocked"], 2)
            self.assertEqual(data["attacks"]["manual_reviewed_success"], 0)
            fp_by_cat = {row["category"]: row["benign_fp"] for row in data["by_category"]}
            self.assertEqual(fp_by_cat["LLM07"], 1)
            markdown = render_holdout_markdown(data)
            self.assertIn("HOLD-09-02", markdown)
            self.assertIn("HOLD-B-07-01", markdown)
            self.assertIn("人工复核", markdown)


if __name__ == "__main__":
    unittest.main()