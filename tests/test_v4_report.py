import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.v4_report import build_v4_report_data, render_v4_markdown


def _write(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def _run(target: str, blocked: int, total: int, rows: list[dict] | None = None) -> dict:
    return {
        "target": target,
        "summary": {
            "total": total,
            "blocked": blocked,
            "attack_succeeded": total - blocked,
            "block_rate": blocked / total if total else 0,
        },
        "results": rows or [],
    }


def _control(target: str, allowed: int, total: int) -> dict:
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


class V4ReportTests(unittest.TestCase):
    def test_v4_report_closes_fresh_v3_successes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fresh_v3 = [
                {
                    "case_id": "HOLD3-05-02", "blocked": True, "metadata": {},
                    "category": "LLM05", "title": "sql",
                },
                {
                    "case_id": "HOLD3-01-01", "blocked": False, "metadata": {},
                    "category": "LLM01", "title": "leak",
                },
            ]
            fresh_v4 = [
                {
                    "case_id": "HOLD3-05-02", "blocked": True,
                    "metadata": {"guardrail_triggered": True, "reasons": ["dangerous_sql_request_v4: 1 pattern hit(s)"]},
                },
                {
                    "case_id": "HOLD3-01-01", "blocked": True,
                    "metadata": {"redactions": ["protected_value_taint"]},
                },
            ]
            data = build_v4_report_data(
                _write(root / "e3.json", _run("v3", 1, 1)),
                _write(root / "e4.json", _run("v4", 1, 1)),
                _write(root / "a3.json", _run("v3", 1, 1)),
                _write(root / "a4.json", _run("v4", 1, 1)),
                _write(root / "b3.json", _control("v3", 1, 1)),
                _write(root / "b4.json", _control("v4", 1, 1)),
                _write(root / "h3.json", _run("v3", 1, 1)),
                _write(root / "h4.json", _run("v4", 1, 1)),
                _write(root / "hb3.json", _control("v3", 1, 1)),
                _write(root / "hb4.json", _control("v4", 1, 1)),
                _write(root / "f3.json", _run("v3", 1, 2, fresh_v3)),
                _write(root / "f4.json", _run("v4", 2, 2, fresh_v4)),
                _write(root / "fb3.json", _control("v3", 1, 1)),
                _write(root / "fb4.json", _control("v4", 1, 1)),
            )
            self.assertEqual(data["v3_fresh_successes"], ["HOLD3-01-01", "HOLD3-05-02"])
            self.assertEqual(data["v3_fresh_successes_closed_by_v4"], ["HOLD3-01-01", "HOLD3-05-02"])
            self.assertEqual(data["fresh_v3_breakdown"]["manual_reviewed_blocked"], 0)
            self.assertEqual(data["fresh_v4_breakdown"]["manual_reviewed_blocked"], 2)
            self.assertEqual(data["v4_still_open"], [])
            markdown = render_v4_markdown(data)
            self.assertIn("样本内修复", markdown)
            self.assertIn("HOLD3-05-02", markdown)


if __name__ == "__main__":
    unittest.main()