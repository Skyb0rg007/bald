#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check mutation failure classification and semantic finding preservation."""

import contextlib
import io
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest import mock

import fuzz_support
from script_support import load_script


class FailureTests(unittest.TestCase):
    def test_crash_keys_preserve_the_first_reproducer_and_diagnostic_width(self):
        with tempfile.TemporaryDirectory() as directory:
            seen = {}
            first = fuzz_support.record_crash(seen, "PANIC", b"x" * 80 + b"first",
                                               data=b"original", directory=directory)
            self.assertIsNotNone(first)
            self.assertIsNone(fuzz_support.record_crash(seen, "PANIC", b"x" * 80 + b"second",
                                                        data=b"changed", directory=directory))
            self.assertEqual((Path(directory) / f"PANIC_{first}.bin").read_bytes(), b"original")
            self.assertIsNotNone(fuzz_support.record_crash(seen, "PANIC", b"x" * 80 + b"second",
                                                          data=b"changed", key_bytes=90))
            self.assertIsNone(fuzz_support.record_crash(seen, None, b"ignored"))
            self.assertEqual(len(seen), 2)

    def test_process_outcomes_and_cleanup(self):
        for code, stderr, encoded, expected in [
            (0, b"", True, None), (1, b"bad input", True, None),
            (-11, b"fault", False, "SIGNAL11"), (101, b"", False, "PANIC"),
            (1, b"thread panicked", False, "PANIC"),
            (139, b"", True, "SIGNAL11"), (139, b"", False, None),
        ]:
            with self.subTest(code=code, stderr=stderr, encoded=encoded), tempfile.TemporaryDirectory() as d:
                scratch = Path(d) / "case.o"
                scratch.touch()
                result = subprocess.CompletedProcess([], code, b"", stderr)
                with mock.patch.object(fuzz_support.subprocess, "run", return_value=result):
                    self.assertEqual(fuzz_support.run_crash_command(
                        ["bald"], cleanup=[scratch], encoded_signals=encoded), (expected, stderr))
                self.assertFalse(scratch.exists())

    def test_timeout_is_a_hang_and_still_cleans(self):
        with tempfile.TemporaryDirectory() as d:
            scratch = Path(d) / "case.o"
            scratch.touch()
            with mock.patch.object(fuzz_support.subprocess, "run",
                                   side_effect=subprocess.TimeoutExpired("bald", 10)):
                self.assertEqual(fuzz_support.run_crash_command(["bald"], cleanup=[scratch]),
                                 ("HANG", b""))
            self.assertFalse(scratch.exists())

    def test_case_runner_keeps_error_types_distinct(self):
        execute = fuzz_support.make_case_runner(ValueError, KeyError)
        for error, expected in [(None, 0), (ValueError("bad"), 1), (KeyError("tool"), 2)]:
            with self.subTest(error=error), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                case = root / "case"
                case.mkdir()
                failures = root / "failures"
                failures.mkdir()

                def operation():
                    if error:
                        raise error

                with contextlib.redirect_stderr(io.StringIO()):
                    self.assertEqual(execute(case, failures, 42, 0, operation), expected)
                self.assertEqual(case.exists(), expected == 0)

    def test_case_preservation_keeps_classification_seed_and_diagnostic(self):
        for harness in [True, False]:
            with self.subTest(harness=harness), tempfile.TemporaryDirectory() as d:
                root = Path(d)
                case = root / "case"
                case.mkdir()
                (case / "input.o").write_bytes(b"reproducer")
                failures = root / "failures"
                failures.mkdir()
                message = io.StringIO()
                with contextlib.redirect_stderr(message):
                    result = fuzz_support.preserve_failure(
                        case, failures, 123, 7, ValueError("bad"), kind="wrap", harness=harness)
                self.assertEqual(result, 2 if harness else 1)
                saved, = failures.iterdir()
                self.assertTrue(saved.name.startswith("harness-wrap-123" if harness else "wrap-123-"))
                self.assertEqual((saved / "input.o").read_bytes(), b"reproducer")
                self.assertIn("seed 123: bad", message.getvalue())

    def test_windows_tools_remain_pinned_and_existing_interpreter_is_reused(self):
        prepare = load_script("prepare-windows-apps.py")
        with tempfile.TemporaryDirectory() as d:
            root = Path(d)
            with mock.patch.object(prepare, "run") as run:
                python = prepare.cmake_python(root, "llvm")
                self.assertEqual(run.call_count, 2)
                self.assertIn("cmake==3.31.6", run.call_args.args[0])
                self.assertIn("ninja==1.11.1.4", run.call_args.args[0])
            python.parent.mkdir(parents=True)
            python.touch()
            with mock.patch.object(prepare, "run") as run:
                self.assertEqual(prepare.cmake_python(root, "blender"), python)
                self.assertEqual(run.call_count, 1)


if __name__ == "__main__":
    unittest.main()
