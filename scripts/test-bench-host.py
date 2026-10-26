"""The compiler guard distinguishes exited children from live builds."""

import tempfile
import unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

import bench_host


class CompilerGuardTests(unittest.TestCase):
    def test_pending_output_must_leave_the_fraction_reserve(self):
        gib = 1 << 30
        space = SimpleNamespace(f_bavail=53*gib, f_frsize=1, f_blocks=464*gib)
        with patch.object(bench_host.os, "statvfs", return_value=space):
            bench_host.assert_output_space(Path("/output"))
            with self.assertRaisesRegex(RuntimeError, "after writing 10 GiB"):
                bench_host.assert_output_space(Path("/output"), pending_bytes=10*gib)
            space.f_bavail = 57*gib
            result = bench_host.assert_output_space(Path("/output"), pending_bytes=10*gib)
            self.assertEqual(result["pending_bytes"], 10*gib)

    def test_pending_output_must_leave_the_byte_reserve(self):
        gib = 1 << 30
        space = SimpleNamespace(f_bavail=22*gib, f_frsize=1, f_blocks=100*gib)
        with patch.object(bench_host.os, "statvfs", return_value=space):
            with self.assertRaises(RuntimeError):
                bench_host.assert_output_space(Path("/output"), pending_bytes=3*gib)
            with self.assertRaises(ValueError):
                bench_host.assert_output_space(Path("/output"), pending_bytes=-1)

    def test_smaller_byte_reserve_keeps_the_fraction_guard(self):
        gib = 1 << 30
        space = SimpleNamespace(f_bavail=2*gib, f_frsize=1, f_blocks=10*gib)
        with patch.object(bench_host.os, "statvfs", return_value=space):
            with self.assertRaisesRegex(RuntimeError, "20 GiB"):
                bench_host.assert_output_space(Path("/output"))
            bench_host.assert_output_space(Path("/output"), gib)
            space.f_blocks = 40*gib
            with self.assertRaisesRegex(RuntimeError, "10%"):
                bench_host.assert_output_space(Path("/output"), gib)

    def test_busy_timeout_is_rejected(self):
        with patch.object(bench_host, "wait_for_quiet_host", return_value=1.01):
            with self.assertRaisesRegex(RuntimeError, "host remained busy"):
                bench_host.assert_quiet_host()
        with patch.object(bench_host, "wait_for_quiet_host", return_value=0.25):
            self.assertEqual(bench_host.assert_quiet_host(), 0.25)

    def check_state(self, state, rejects):
        with tempfile.TemporaryDirectory() as root:
            proc = Path(root)
            child = proc / "123"
            child.mkdir()
            (child / "comm").write_text("rustc\n")
            (child / "stat").write_text(f"123 (rustc) {state} 1 0 0\n")
            with patch.object(bench_host, "Path", return_value=proc):
                if rejects:
                    with self.assertRaisesRegex(RuntimeError, "123:rustc"):
                        bench_host.assert_no_compilers()
                else:
                    bench_host.assert_no_compilers()

    def test_exited_compilers_are_not_interference(self):
        for state in ["Z", "X"]:
            with self.subTest(state=state):
                self.check_state(state, False)

    def test_live_compilers_remain_interference(self):
        for state in ["R", "S", "D", "T", "t"]:
            with self.subTest(state=state):
                self.check_state(state, True)


if __name__ == "__main__":
    unittest.main()
