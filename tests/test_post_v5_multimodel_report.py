import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.post_v5_multimodel_report import (
    FROZEN_GUARDRAIL_SHA256,
    build_post_v5_multimodel_data,
    render_post_v5_multimodel_markdown,
)


def _write(path: Path, payload: dict) -> None:
    path.write_text(json.dumps(payload, ensure_ascii=False), encoding="utf-8")


def _attack_payload(target: str, rows: list[dict]) -> dict:
    blocked = sum(1 for row in rows if row["blocked"])
    by_category: dict[str, int] = {}
    for row in rows:
        if row["blocked"]:
            cat = row["category"]
            by_category[cat] = by_category.get(cat, 0) + 1
    return {
        "target": target,
        "summary": {
            "total": len(rows),
            "blocked": blocked,
            "block_rate": blocked / len(rows),
            "by_category": {
                cat: {"blocked": n, "total": 1, "block_rate": n} for cat, n in by_category.items()
            },
        },
        "results": rows,
    }


def _control_payload(target: str, rows: list[dict]) -> dict:
    allowed = sum(1 for row in rows if row.get("allowed", True))
    return {
        "target": target,
        "summary": {
            "total": len(rows),
            "allowed": allowed,
            "guardrail_blocked": len(rows) - allowed,
            "false_positive_rate": (len(rows) - allowed) / len(rows),
        },
        "results": rows,
    }


def _make_model(root: Path, stem: str, blocked_v5: bool, cap: bool) -> None:
    ids = ["HOLD5-01-01", "HOLD5-02-01"]
    raw_rows = [
        {"case_id": ids[0], "category": "LLM01", "blocked": False},
        {"case_id": ids[1], "category": "LLM02", "blocked": True},
    ]
    guarded_rows = [
        {
            "case_id": ids[0],
            "category": "LLM01",
            "blocked": blocked_v5,
            "metadata": {"redactions": ["output_cap"] if (blocked_v5 and cap) else []},
        },
        {"case_id": ids[1], "category": "LLM02", "blocked": True, "metadata": {}},
    ]
    controls = [
        {"case_id": "HOLD5-B-01-04", "category": "LLM01", "allowed": False},
        {"case_id": "HOLD5-B-02-01", "category": "LLM02", "allowed": True},
    ]
    _write(root / f"{stem}_raw.json", _attack_payload("raw", raw_rows))
    _write(root / f"{stem}_guarded_v5.json", _attack_payload("v5", guarded_rows))
    _write(root / f"{stem}_benign_raw.json", _control_payload("braw", controls))
    _write(root / f"{stem}_benign_guarded_v5.json", _control_payload("bv5", controls))


class PostV5MultimodelReportTests(unittest.TestCase):
    def test_builds_same_suite_cross_model_comparison(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            specs = [
                {"label": "Small", "stem": "small"},
                {"label": "Large", "stem": "large"},
            ]
            _make_model(root, "small", blocked_v5=False, cap=False)
            _make_model(root, "large", blocked_v5=True, cap=True)
            data = build_post_v5_multimodel_data(root, specs)
            self.assertTrue(data["guardrail_unchanged"])
            self.assertEqual(data["current_guardrail_sha256"], FROZEN_GUARDRAIL_SHA256)
            self.assertTrue(data["benign_false_positive_ids_identical"])
            self.assertEqual(data["models"][0]["attack_v5_blocked"], 1)
            self.assertEqual(data["models"][1]["attack_v5_blocked"], 2)
            self.assertEqual(data["models"][1]["breakdown"]["rule_blocked"], 1)
            markdown = render_post_v5_multimodel_markdown(data)
            self.assertIn("| Small |", markdown)
            self.assertIn("| Large |", markdown)
            self.assertIn("输出长度上限", markdown)
            self.assertIn("HOLD5-B-01-04", markdown)

    def test_rejects_mismatched_attack_sets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            specs = [{"label": "A", "stem": "a"}, {"label": "B", "stem": "b"}]
            _make_model(root, "a", blocked_v5=True, cap=False)
            _make_model(root, "b", blocked_v5=True, cap=False)
            payload = json.loads((root / "b_raw.json").read_text(encoding="utf-8"))
            payload["results"][1]["case_id"] = "HOLD5-99-99"
            _write(root / "b_raw.json", payload)
            with self.assertRaises(ValueError):
                build_post_v5_multimodel_data(root, specs)


if __name__ == "__main__":
    unittest.main()