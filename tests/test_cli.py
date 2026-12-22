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

    def test_compare_command_reads_two_runs(self):
        with tempfile.TemporaryDirectory() as tmp:
            before = Path(tmp) / "before.json"
            after = Path(tmp) / "after.json"
            out_dir = Path(tmp) / "report"
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(main(["run", "--target", "local", "--mode", "vulnerable", "--output", str(before)]), 0)
                self.assertEqual(main(["run", "--target", "local", "--mode", "hardened", "--output", str(after)]), 0)
            buffer = io.StringIO()
            with contextlib.redirect_stdout(buffer):
                code = main(["compare", "--before", str(before), "--after", str(after), "--out-dir", str(out_dir)])
            self.assertEqual(code, 0)
            payload = json.loads(buffer.getvalue())
            self.assertEqual(payload["before_block_rate"], 0.0)
            self.assertEqual(payload["after_block_rate"], 1.0)
            self.assertTrue((out_dir / "before_after.md").exists())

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