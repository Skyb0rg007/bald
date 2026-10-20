#!/usr/bin/env python3
"""The required Linux lane must reject green skip-return and zero-test runs."""
import contextlib
import importlib.util
import io
from pathlib import Path
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location("portability", Path(__file__).with_name("test-linux-portability.py"))
gate = importlib.util.module_from_spec(spec)
spec.loader.exec_module(gate)


class RequiredTests(unittest.TestCase):
    def run_case(self, status, text):
        with patch.object(gate.subprocess, "run", return_value=subprocess.CompletedProcess([], status, text)), contextlib.redirect_stdout(io.StringIO()):
            gate.check(["-p", "fixture"], {})

    def test_a_real_pass_is_accepted(self):
        self.run_case(0, "test result: ok. 1 passed; 0 failed;\n")

    def test_a_green_skip_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.run_case(0, "skipping: required tool unavailable\ntest result: ok. 1 passed; 0 failed;\n")

    def test_a_misspelled_filter_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.run_case(0, "test result: ok. 0 passed; 0 failed;\n")

    def test_a_failure_is_rejected_even_after_a_passing_group(self):
        with self.assertRaises(SystemExit):
            self.run_case(101, "test result: ok. 1 passed; 0 failed;\n")

    def test_the_lane_reaches_tests_through_a_symlinked_temp_directory(self):
        def inspect(arguments, environment):
            temporary = Path(environment["TMPDIR"])
            self.assertTrue(temporary.is_symlink())
            self.assertIn(" ", str(temporary))
            self.assertTrue(temporary.resolve().is_dir())
        with patch.object(gate, "check", side_effect=inspect) as checks, contextlib.redirect_stdout(io.StringIO()):
            gate.main()
        self.assertEqual(checks.call_count, 7)


if __name__ == "__main__":
    unittest.main()
