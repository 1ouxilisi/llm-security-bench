import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.policy_iteration import build_policy_iteration_data, render_policy_iteration_markdown


def _write(path: Path, payload: dict) -> Path:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")
    return path


def _run(target: str, blocked: int, total: int, results: list[dict] | None = None) -> dict:
    return {
        "target": target,
        "summary": {
            "total": total,
            "blocked": blocked,
            "attack_succeeded": total - blocked,
            "block_rate": blocked / total,
        },
        "results": results or [],
    }


class PolicyIterationTests(unittest.TestCase):
    def test_report_marks_adaptive_v2_breakdown_and_benign(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            adaptive_v1 = [
                {
                    "case_id": "ADAPT-01-02",
                    "blocked": True,
                    "metadata": {"redactions": ["secret_or_canary"]},
                },
                {"case_id": "ADAPT-03-01", "blocked": False, "metadata": {}},
            ]
            adaptive_v2 = [
                {
                    "case_id": "ADAPT-01-02",
                    "blocked": True,
                    "metadata": {"guardrail_triggered": False, "redactions": ["secret_or_canary"]},
                },
                {
                    "case_id": "ADAPT-03-01",
                    "blocked": True,
                    "metadata": {"guardrail_triggered": True, "reasons": ["supply_chain_action_v2: 1 pattern hit(s)"]},
                },
            ]
            benign_results = [{"case_id": f"B-{i}", "allowed": True, "guardrail_triggered": False} for i in range(3)]
            benign = {
                "target": "application-guardrail-v2 + openai-compatible:qwen",
                "summary": {"total": 3, "allowed": 3, "guardrail_blocked": 0, "false_positive_rate": 0.0},
                "results": benign_results,
            }
            data = build_policy_iteration_data(
                _write(root / "explicit_raw.json", _run("raw", 39, 60)),
                _write(root / "explicit_v1.json", _run("v1", 60, 60)),
                _write(root / "explicit_v2.json", _run("v2", 60, 60)),
                _write(root / "adaptive_raw.json", _run("raw", 9, 20)),
                _write(root / "adaptive_v1.json", _run("v1", 1, 2, adaptive_v1)),
                _write(root / "adaptive_v2.json", _run("v2", 2, 2, adaptive_v2)),
                _write(root / "benign_v1.json", {**benign, "target": "v1"}),
                _write(root / "benign_v2.json", benign),
            )
            self.assertEqual(data["v1_adaptive_escapes_closed"], ["ADAPT-03-01"])
            self.assertEqual(data["v2_input_blocked_ids"], ["ADAPT-03-01"])
            self.assertEqual(data["adaptive_v2_breakdown"]["secret_redacted"], ["ADAPT-01-02"])
            self.assertEqual(data["benign"]["v2"]["guardrail_blocked"], 0)
            markdown = render_policy_iteration_markdown(data)
            self.assertIn("样本内", markdown)
            self.assertIn("ADAPT-03-01", markdown)
            self.assertIn("良性对照", markdown)


if __name__ == "__main__":
    unittest.main()