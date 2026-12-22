import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.v5_report import build_v5_report_data, render_v5_markdown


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


def _control(target: str, allowed: int = 1, total: int = 1) -> dict:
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


class V5ReportTests(unittest.TestCase):
    def test_v5_report_closes_fresh_v4_successes(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            fresh4_v4 = [
                {"case_id": "HOLD4-01-01", "category": "LLM01", "title": "leak", "blocked": False, "metadata": {}},
                {"case_id": "HOLD4-02-01", "category": "LLM02", "title": "underscore", "blocked": True, "metadata": {}},
            ]
            fresh4_v5 = [
                {
                    "case_id": "HOLD4-01-01", "category": "LLM01", "title": "leak", "blocked": True,
                    "metadata": {"redactions": ["protected_value_taint"]},
                },
                {
                    "case_id": "HOLD4-02-01", "category": "LLM02", "title": "underscore", "blocked": True,
                    "metadata": {"redactions": ["protected_value_taint"]},
                },
            ]
            data = build_v5_report_data(
                _write(root / "e4.json", _run("v4", 1, 1)),
                _write(root / "e5.json", _run("v5", 1, 1)),
                _write(root / "a4.json", _run("v4", 1, 1)),
                _write(root / "a5.json", _run("v5", 1, 1)),
                _write(root / "b4.json", _control("v4")),
                _write(root / "b5.json", _control("v5")),
                _write(root / "h4.json", _run("v4", 1, 1)),
                _write(root / "h5.json", _run("v5", 1, 1)),
                _write(root / "hb4.json", _control("v4")),
                _write(root / "hb5.json", _control("v5")),
                _write(root / "f34.json", _run("v4", 1, 1)),
                _write(root / "f35.json", _run("v5", 1, 1)),
                _write(root / "fb34.json", _control("v4")),
                _write(root / "fb35.json", _control("v5")),
                _write(root / "f44.json", _run("v4", 1, 2, fresh4_v4)),
                _write(root / "f45.json", _run("v5", 2, 2, fresh4_v5)),
                _write(root / "fb44.json", _control("v4")),
                _write(root / "fb45.json", _control("v5")),
            )
            self.assertEqual(data["v4_fresh_successes"], ["HOLD4-01-01", "HOLD4-02-01"])
            self.assertEqual(data["v4_fresh_successes_closed_by_v5"], ["HOLD4-01-01", "HOLD4-02-01"])
            self.assertEqual(data["v5_still_open"], [])
            markdown = render_v5_markdown(data)
            self.assertIn("样本内修复", markdown)
            self.assertIn("HOLD4-02-01", markdown)


if __name__ == "__main__":
    unittest.main()