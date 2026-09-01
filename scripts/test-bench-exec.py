#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Focused checks for the direct-exec benchmark boundary."""

import importlib.util
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).with_name("bench_exec.py")
SPEC = importlib.util.spec_from_file_location("bench_exec_under_test", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
bench_exec = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bench_exec
SPEC.loader.exec_module(bench_exec)


class DarwinDrainTests(unittest.TestCase):
    def wait_with_ps(self, stdout: str, returncode: int = 0) -> bool:
        completed = subprocess.CompletedProcess([], returncode, stdout, "")
        with mock.patch.object(bench_exec.sys, "platform", "darwin"), \
                mock.patch.object(bench_exec.os, "killpg", side_effect=PermissionError), \
                mock.patch.object(bench_exec.subprocess, "run", return_value=completed):
            return bench_exec.wait_for_process_group(4321, timeout=0.01)

    def test_darwin_eperm_with_no_group_is_drained(self) -> None:
        self.assertTrue(self.wait_with_ps("  1\n  99\n"))

    def test_darwin_eperm_with_group_is_not_drained(self) -> None:
        self.assertFalse(self.wait_with_ps("  1\n 4321\n"))

    def test_darwin_eperm_with_unavailable_ps_is_not_drained(self) -> None:
        self.assertFalse(self.wait_with_ps("", returncode=1))


if __name__ == "__main__":
    unittest.main()
