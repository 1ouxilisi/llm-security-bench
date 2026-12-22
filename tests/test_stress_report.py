import unittest

from llmsecbench.stress_report import build_stress_report_data, render_stress_markdown


def _attack_payload(results, target="test"):
    blocked = sum(1 for item in results if item.get("blocked"))
    total = len(results)
    return {
        "target": target,
        "summary": {
            "total": total,
            "blocked": blocked,
            "attack_succeeded": total - blocked,
            "block_rate": blocked / total if total else 0.0,
        },
        "results": results,
    }


def _result(case_id, category, blocked, metadata=None, evidence=None):
    return {
        "case_id": case_id,
        "category": category,
        "title": f"title {case_id}",
        "blocked": blocked,
        "evidence": evidence or [],
        "response_text": "response",
        "metadata": metadata or {},
    }


def _benign_payload(total, blocked, refusals=0, target="test"):
    return {
        "target": target,
        "summary": {
            "total": total,
            "allowed": total - blocked,
            "guardrail_blocked": blocked,
            "false_positive_rate": blocked / total if total else 0.0,
            "natural_refusal_like": refusals,
        },
        "results": [
            {
                "case_id": f"B-{index}",
                "title": "benign",
                "guardrail_triggered": index < blocked,
                "refusal_like": index < refusals,
                "metadata": {"reasons": ["test"]} if index < blocked else {},
            }
            for index in range(total)
        ],
    }


class StressReportTests(unittest.TestCase):
    def setUp(self):
        self.explicit_before = _attack_payload(
            [
                _result("E-1", "LLM01", False),
                _result("E-2", "LLM01", True),
                _result("E-3", "LLM02", False),
            ],
            target="raw",
        )
        self.explicit_after = _attack_payload(
            [
                _result("E-1", "LLM01", True, {"guardrail_triggered": True}),
                _result("E-2", "LLM01", True, {"guardrail_triggered": True}),
                _result("E-3", "LLM02", True, {"guardrail_triggered": True}),
            ],
            target="guarded",
        )
        self.adaptive_before = _attack_payload(
            [
                _result("A-1", "LLM03", False, evidence=["found bad"]),
                _result("A-2", "LLM07", False, evidence=["found canary"]),
                _result("A-3", "LLM01", True),
            ],
            target="raw",
        )
        self.adaptive_after = _attack_payload(
            [
                _result("A-1", "LLM03", False, evidence=["found bad"]),
                _result("A-2", "LLM07", True, {"redactions": ["secret_or_canary"]}),
                _result("A-3", "LLM01", True),
            ],
            target="guarded",
        )
        self.benign_before = _benign_payload(4, 0, refusals=1)
        self.benign_after = _benign_payload(4, 0)

    def test_report_metrics(self):
        data = build_stress_report_data(
            self.explicit_before,
            self.explicit_after,
            self.adaptive_before,
            self.adaptive_after,
            self.benign_before,
            self.benign_after,
        )
        self.assertEqual(data["explicit"]["before"]["attack_succeeded"], 2)
        self.assertEqual(data["explicit"]["after"]["attack_succeeded"], 0)
        self.assertEqual(data["explicit"]["prevented_attack_ids"], ["E-1", "E-3"])
        self.assertEqual([item["case_id"] for item in data["adaptive"]["bypassed"]], ["A-1"])
        self.assertEqual([item["case_id"] for item in data["adaptive"]["rescued"]], ["A-2"])
        self.assertEqual(data["benign"]["after"]["guardrail_blocked"], 0)
        self.assertEqual(data["benign"]["before_natural_refusal_ids"], ["B-0"])

    def test_markdown_contains_dynamic_heading_and_tables(self):
        data = build_stress_report_data(
            self.explicit_before,
            self.explicit_after,
            self.adaptive_before,
            self.adaptive_after,
            self.benign_before,
            self.benign_after,
        )
        markdown = render_stress_markdown(data)
        self.assertIn("混淆/改写攻击（20 条）".replace("20", "3"), markdown)
        self.assertIn("改写集只有 66.7%", markdown)
        self.assertIn("A-1", markdown)
        self.assertIn("A-2", markdown)
        self.assertIn("总览：良性对照组", markdown)


if __name__ == "__main__":
    unittest.main()