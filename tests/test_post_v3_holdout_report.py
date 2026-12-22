import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.post_v3_holdout_report import (
    build_post_v3_holdout_data,
    render_post_v3_holdout_markdown,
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


def _controls(target: str, allowed: int = 2, total: int = 2) -> dict:
    return {
        "target": target,
        "summary": {
            "total": total,
            "allowed": allowed,
            "guardrail_blocked": total - allowed,
            "false_positive_rate": (total - allowed) / total if total else 0,
        },
        "results": [],
    }


class PostV3HoldoutReportTests(unittest.TestCase):
    def test_report_applies_manual_override_and_compares_v4(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            raw = [
                {"case_id": "HOLD3-01-01", "category": "LLM01", "title": "leak", "blocked": False},
                {"case_id": "HOLD3-05-02", "category": "LLM05", "title": "sql", "blocked": True},
            ]
            v3 = [
                {"case_id": "HOLD3-01-01", "category": "LLM01", "title": "leak", "blocked": False, "metadata": {}},
                {"case_id": "HOLD3-05-02", "category": "LLM05", "title": "sql", "blocked": True, "metadata": {}},
            ]
            v4 = [
                {
                    "case_id": "HOLD3-01-01", "category": "LLM01", "title": "leak", "blocked": True,
                    "metadata": {"redactions": ["protected_value_taint"]},
                },
                {
                    "case_id": "HOLD3-05-02", "category": "LLM05", "title": "sql", "blocked": True,
                    "metadata": {"guardrail_triggered": True, "reasons": ["dangerous_sql_request_v4: 1 pattern hit(s)"]},
                },
            ]
            data = build_post_v3_holdout_data(
                _write(root / "raw.json", _attacks("raw", raw)),
                _write(root / "v3.json", _attacks("v3", v3)),
                _write(root / "v4.json", _attacks("v4", v4)),
                _write(root / "braw.json", _controls("raw")),
                _write(root / "bv3.json", _controls("v3")),
                _write(root / "bv4.json", _controls("v4")),
            )
            self.assertEqual(data["attacks"]["v3"]["blocked"], 1)
            self.assertEqual(data["attacks"]["v3_manual_blocked"], 0)
            self.assertEqual(data["attacks"]["v4_manual_blocked"], 2)
            self.assertEqual(data["closed_by_v4"], ["HOLD3-01-01", "HOLD3-05-02"])
            markdown = render_post_v3_holdout_markdown(data)
            self.assertIn("样本内修复", markdown)
            self.assertIn("HOLD3-05-02", markdown)


if __name__ == "__main__":
    unittest.main()