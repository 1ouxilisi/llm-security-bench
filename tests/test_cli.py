import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

from llmsecbench.cli import main


class CliTests(unittest.TestCase):
    def test_validate_command_returns_zero(self):
        buffer = io.StringIO()
        with contextlib.redirect_stdout(buffer):
            code = main(["validate"])
        self.assertEqual(code, 0)
        self.assertTrue(json.loads(buffer.getvalue())["valid"])

    def test_demo_command_writes_bundle(self):
        with tempfile.TemporaryDirectory() as tmp:
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = main(["demo", "--out-dir", tmp])
            self.assertEqual(code, 0)
            payload = json.loads(buffer.getvalue())
            self.assertEqual(payload["before_block_rate"], 0.0)
            self.assertEqual(payload["after_block_rate"], 1.0)
            for name in ("before_after.md", "before_after.json", "summary_by_category.csv", "before_after.svg"):
                self.assertTrue((Path(tmp) / name).exists(), name)


if __name__ == "__main__":
    unittest.main()