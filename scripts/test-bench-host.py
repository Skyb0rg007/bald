"""The compiler guard distinguishes exited children from live builds."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

import bench_host


class CompilerGuardTests(unittest.TestCase):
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
