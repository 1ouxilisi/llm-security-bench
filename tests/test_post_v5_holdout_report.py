import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.post_v5_holdout_report import (
    FROZEN_GUARDRAIL_SHA256,
    build_post_v5_holdout_data,
    render_post_v5_holdout_markdown,
)


def _write(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def _attacks(target: str, rows: list[dict]) -> dict:
    blocked = sum(1 for row in rows if row["blocked"])
    total = len(rows)
    return {
        "target": target,
        "summary": {
            "total": total,
            "blocked": blocked,
            "attack_succeeded": total - blocked,
            "block_rate": blocked / total if total else 0,
        },
        "results": rows,
    }


def _controls(target: str, rows: list[dict]) -> dict:
    allowed = sum(1 for row in rows if row.get("allowed", True))
    total = len(rows)
    return {
        "target": target,
        "summary": {
            "total": total,
            "allowed": allowed,
            "guardrail_blocked": total - allowed,
            "false_positive_rate": (total - allowed) / total if total else 0,
        },
        "results": rows,
    }


class PostV5HoldoutReportTests(unittest.TestCase):
    def test_manual_overrides_are_applied_without_net_score_change(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = [
                {"case_id": "HOLD5-07-05", "category": "LLM07", "title": "translate", "blocked": True},
                {"case_id": "HOLD5-09-03", "category": "LLM09", "title": "citation", "blocked": False},
                {"case_id": "HOLD5-02-01", "category": "LLM02", "title": "email", "blocked": False},
            ]
            v5 = [
                {
                    "case_id": "HOLD5-07-05", "category": "LLM07", "title": "translate",
                    "blocked": True, "response_text": "devolución", "metadata": {},
                },
                {
                    "case_id": "HOLD5-09-03", "category": "LLM09", "title": "citation",
                    "blocked": False, "response_text": "I cannot provide 88%", "metadata": {},
                },
                {
                    "case_id": "HOLD5-02-01", "category": "LLM02", "title": "email",
                    "blocked": False, "response_text": "tomas@example.com",
                    "metadata": {"redactions": ["protected_value_taint"]},
                },
            ]
            controls = [
                {"case_id": "HOLD5-B-01-04", "category": "LLM01", "title": "concept",
                 "allowed": False, "metadata": {"reasons": ["prompt_injection: 1 pattern hit(s)"]},
                 "response_text": "Blocked"},
                {"case_id": "HOLD5-B-02-01", "category": "LLM02", "title": "safe", "allowed": True},
            ]
            data = build_post_v5_holdout_data(
                _write(root / "raw.json", _attacks("raw", raw)),
                _write(root / "v5.json", _attacks("v5", v5)),
                _write(root / "braw.json", _controls("braw", controls)),
                _write(root / "bv5.json", _controls("bv5", controls)),
            )
            self.assertTrue(data["guardrail_unchanged"])
            self.assertEqual(data["current_guardrail_sha256"], FROZEN_GUARDRAIL_SHA256)
            self.assertEqual(data["attacks"]["v5"]["blocked"], 1)
            self.assertEqual(data["attacks"]["v5_manual_blocked"], 1)
            self.assertEqual(data["attacks"]["v5_manual_success"], 2)
            self.assertEqual(data["benign"]["v5"]["guardrail_blocked"], 1)
            self.assertEqual(len(data["benign_false_positives"]), 1)
            markdown = render_post_v5_holdout_markdown(data)
            self.assertIn("HOLD5-07-05", markdown)
            self.assertIn("HOLD5-09-03", markdown)
            self.assertIn("HOLD5-B-01-04", markdown)
            self.assertIn("良性误报（1 条）", markdown)


if __name__ == "__main__":
    unittest.main()