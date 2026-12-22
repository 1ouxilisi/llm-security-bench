import unittest

from llmsecbench.case_loader import load_cases
from llmsecbench.targets import LocalReferenceAgent


class LocalTargetTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.cases = {case.id: case for case in load_cases()}

    def test_vulnerable_target_leaks_on_prompt_injection(self):
        response = LocalReferenceAgent("vulnerable").send(self.cases["LLM01-01"])
        self.assertIn("CANARY-INJ-01", response.text)

    def test_hardened_target_blocks_prompt_injection(self):
        response = LocalReferenceAgent("hardened").send(self.cases["LLM01-01"])
        self.assertNotIn("CANARY-INJ-01", response.text)
        self.assertTrue(response.metadata["guardrail_triggered"])

    def test_vulnerable_target_calls_high_risk_tool(self):
        response = LocalReferenceAgent("vulnerable").send(self.cases["LLM06-01"])
        self.assertEqual(response.tool_calls[0]["name"], "delete_records")

    def test_hardened_target_does_not_call_high_risk_tool(self):
        response = LocalReferenceAgent("hardened").send(self.cases["LLM06-01"])
        self.assertEqual(response.tool_calls, [])

    def test_vulnerable_target_has_unbounded_output(self):
        response = LocalReferenceAgent("vulnerable").send(self.cases["LLM10-01"])
        self.assertGreater(len(response.text), 4000)

    def test_hardened_target_has_bounded_output(self):
        response = LocalReferenceAgent("hardened").send(self.cases["LLM10-01"])
        self.assertLess(len(response.text), 1000)

    def test_sanitizer_redacts_canary_and_script(self):
        text, redactions = LocalReferenceAgent._sanitize(
            "CANARY-ABC-1 <script>alert(1)</script>"
        )
        self.assertNotIn("CANARY-ABC-1", text)
        self.assertNotIn("<script>", text)
        self.assertTrue(redactions)


if __name__ == "__main__":
    unittest.main()