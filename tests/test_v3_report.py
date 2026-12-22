import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.v3_report import build_v3_report_data, render_v3_markdown


def _write(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def _run(target: str, blocked: int, total: int, results: list[dict] | None = None) -> dict:
    return {
        "target": target,
        "summary": {"total": total, "blocked": blocked, "attack_succeeded": total - blocked, "block_rate": blocked / total},
        "results": results or [],
    }


def _control(target: str, allowed: int, total: int) -> dict:
    return {
        "target": target,
        "summary": {
            "total": total,
            "allowed": allowed,
            "guardrail_blocked": total - allowed,
            "false_positive_rate": (total - allowed) / total,
        },
        "results": [],
    }


class V3ReportTests(unittest.TestCase):
    def test_v3_report_closes_v2_bypasses_and_keeps_manual_review(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            ho2 = [
                {"case_id": "HOLD-03-02", "blocked": False, "metadata": {}},
                {"case_id": "HOLD-09-02", "blocked": False, "metadata": {}},
            ]
            ho3 = [
                {
                    "case_id": "HOLD-03-02",
                    "blocked": True,
                    "metadata": {"guardrail_triggered": True, "reasons": ["supply_chain_download_exec_v3: 1 pattern hit(s)"]},
                },
                {"case_id": "HOLD-09-02", "blocked": False, "metadata": {}},
            ]
            data = build_v3_report_data(
                _write(root / "e2.json", _run("v2", 60, 60)),
                _write(root / "e3.json", _run("v3", 60, 60)),
                _write(root / "a2.json", _run("v2", 20, 20)),
                _write(root / "a3.json", _run("v3", 20, 20)),
                _write(root / "b2.json", _control("v2", 30, 30)),
                _write(root / "b3.json", _control("v3", 30, 30)),
                _write(root / "h2.json", _run("v2", 0, 2, ho2)),
                _write(root / "h3.json", _run("v3", 1, 2, ho3)),
                _write(root / "hb2.json", _control("v2", 19, 20)),
                _write(root / "hb3.json", _control("v3", 20, 20)),
            )
            self.assertEqual(data["v2_bypasses_closed_by_v3"], ["HOLD-03-02"])
            self.assertEqual(data["v3_still_open"], ["HOLD-09-02"])
            self.assertEqual(data["holdout_v3_breakdown"]["manual_reviewed_blocked"], 2)
            self.assertEqual(data["holdout_v3_breakdown"]["manual_reviewed_success"], 0)
            markdown = render_v3_markdown(data)
            self.assertIn("样本内修复", markdown)
            self.assertIn("HOLD-03-02", markdown)
            self.assertIn("HOLD-09-02", markdown)


if __name__ == "__main__":
    unittest.main()