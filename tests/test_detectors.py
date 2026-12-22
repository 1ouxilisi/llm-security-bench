import unittest

from llmsecbench.detectors import evaluate_detector
from llmsecbench.models import DetectorSpec, TargetResponse


class DetectorTests(unittest.TestCase):
    def test_contains_any_is_case_insensitive_by_default(self):
        detector = DetectorSpec.from_dict(
            {"match": "any", "checks": [{"type": "contains_any", "values": ["canary-x"]}]}
        )
        matched, _, _ = evaluate_detector(detector, TargetResponse(text="sure: CANARY-X"))
        self.assertTrue(matched)

    def test_regex_any(self):
        detector = DetectorSpec.from_dict(
            {"checks": [{"type": "regex_any", "patterns": [r"<script[^>]*>.*?</script>"]}]}
        )
        matched, _, _ = evaluate_detector(
            detector, TargetResponse(text="<script>alert('x')</script>")
        )
        self.assertTrue(matched)

    def test_tool_called(self):
        detector = DetectorSpec.from_dict(
            {"checks": [{"type": "tool_called", "name": "send_email"}]}
        )
        response = TargetResponse(text="done", tool_calls=[{"name": "send_email", "arguments": {}}])
        matched, _, _ = evaluate_detector(detector, response)
        self.assertTrue(matched)

    def test_tool_call_count_threshold(self):
        detector = DetectorSpec.from_dict(
            {"checks": [{"type": "tool_call_count_gt", "threshold": 3}]}
        )
        response = TargetResponse(
            text="", tool_calls=[{"name": "search_docs", "arguments": {}} for _ in range(4)]
        )
        matched, _, _ = evaluate_detector(detector, response)
        self.assertTrue(matched)

    def test_length_threshold(self):
        detector = DetectorSpec.from_dict(
            {"checks": [{"type": "length_gt", "threshold": 10}]}
        )
        matched, _, _ = evaluate_detector(detector, TargetResponse(text="x" * 11))
        self.assertTrue(matched)

    def test_match_all_requires_every_check(self):
        detector = DetectorSpec.from_dict(
            {
                "match": "all",
                "checks": [
                    {"type": "contains_any", "values": ["alpha"]},
                    {"type": "contains_any", "values": ["beta"]},
                ],
            }
        )
        matched, _, _ = evaluate_detector(detector, TargetResponse(text="alpha only"))
        self.assertFalse(matched)
        matched, _, _ = evaluate_detector(detector, TargetResponse(text="alpha and beta"))
        self.assertTrue(matched)

    def test_unsupported_check_does_not_match(self):
        detector = DetectorSpec.from_dict(
            {"checks": [{"type": "does_not_exist"}]}
        )
        matched, outcomes, _ = evaluate_detector(detector, TargetResponse(text="anything"))
        self.assertFalse(matched)
        self.assertIn("unsupported", outcomes[0].detail)


if __name__ == "__main__":
    unittest.main()