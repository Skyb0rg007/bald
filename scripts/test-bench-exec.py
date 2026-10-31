#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Focused checks for the direct-exec benchmark boundary."""

import importlib.util
import subprocess
import os
import shutil
import tempfile
import sys
import time
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).with_name("bench_exec.py")
SPEC = importlib.util.spec_from_file_location("bench_exec_under_test", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
bench_exec = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = bench_exec
SPEC.loader.exec_module(bench_exec)


@unittest.skipUnless(hasattr(os, "fork"), "requires POSIX fork")
class BlockedLinkerTests(unittest.TestCase):
    def test_child_waits_for_go_and_keeps_environment_and_directory(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            command = [sys.executable, "-c",
                       "import os,pathlib; pathlib.Path('result').write_text(os.environ['PROBE'])"]
            pid, go = bench_exec.blocked_linker(command, root, dict(os.environ, PROBE="ready"), root)
            try:
                self.assertEqual((root / "cgroup.procs").read_text(), str(pid))
                self.assertFalse((root / "result").exists())
            finally:
                os.write(go, b"G")
                os.close(go)
                _, status = os.waitpid(pid, 0)
            self.assertEqual(os.waitstatus_to_exitcode(status), 0)
            self.assertEqual((root / "result").read_text(), "ready")

    def test_failed_cgroup_entry_is_reaped_and_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(bench_exec.LauncherError) as caught:
                bench_exec.blocked_linker(["/bin/true"], directory, dict(os.environ),
                                          Path(directory) / "missing")
            self.assertEqual(caught.exception.exit_code, 127)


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

    def test_darwin_eperm_waits_for_an_exiting_group(self) -> None:
        with mock.patch.object(bench_exec.sys, "platform", "darwin"), \
                mock.patch.object(bench_exec.os, "killpg", side_effect=PermissionError), \
                mock.patch.object(bench_exec, "darwin_process_group_exists",
                                  side_effect=[True, False]):
            self.assertTrue(bench_exec.wait_for_process_group(4321, timeout=1))

    def test_darwin_eperm_with_unavailable_ps_is_not_drained(self) -> None:
        self.assertFalse(self.wait_with_ps("", returncode=1))


class LinuxDrainTests(unittest.TestCase):
    def group_has_work(self, records):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for pid, record in enumerate(records, 1):
                entry = root / str(pid)
                entry.mkdir()
                (entry / 'stat').write_text(record)
            with mock.patch.object(bench_exec, 'Path', return_value=root):
                return bench_exec.linux_process_group_has_work(4321)

    def test_zombies_do_not_keep_a_group_active(self):
        self.assertFalse(self.group_has_work(['1 (name with ) spaces) Z 1 4321 0']))

    def test_live_descendant_keeps_a_group_active(self):
        self.assertTrue(self.group_has_work([
            '1 (exited) Z 1 4321 0', '2 (worker) S 1 4321 0',
        ]))

    def test_other_groups_do_not_keep_a_group_active(self):
        self.assertFalse(self.group_has_work(['1 (worker) R 1 9876 0']))

    def test_malformed_snapshot_does_not_prove_completion(self):
        self.assertIsNone(self.group_has_work(['invalid stat']))

    def test_missing_proc_does_not_prove_completion(self):
        with mock.patch.object(bench_exec, 'Path') as path:
            path.return_value.iterdir.side_effect = PermissionError
            self.assertIsNone(bench_exec.linux_process_group_has_work(4321))


class OutputVerificationTests(unittest.TestCase):
    def test_verified_run_requires_both_success_and_drained_descendants(self):
        for code, drained, valid, expected in [(0, True, True, True), (1, True, True, False),
                                               (0, False, True, False), (0, True, False, False)]:
            with self.subTest(code=code, drained=drained, valid=valid), \
                    mock.patch.object(bench_exec, "run", return_value=(2.5, code, drained, None)), \
                    mock.patch.object(bench_exec, "verify_output", return_value=valid) as verify, \
                    mock.patch.object(bench_exec, "remove_output") as remove:
                result = bench_exec.verified_run(["linker"], Path("output"), 17,
                                                 cwd=Path.cwd(), environment={})
                self.assertEqual(result, (2.5, expected))
                self.assertEqual(verify.called, code == 0 and drained)
                remove.assert_called_once_with(Path("output"))

    def test_executes_fixture_with_arguments_and_environment(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "linked output"
            output.write_text(
                '#!/bin/sh\n'
                'if [ "$1" = "--version" ]; then exit 0; fi\n'
                'exit "$FIXTURE_EXIT"\n'
            )
            output.chmod(0o700)
            environment = dict(os.environ, FIXTURE_EXIT="17")
            self.assertTrue(bench_exec.verify_output(output, 17, environment))
            self.assertFalse(bench_exec.verify_output(output, 26, environment))
            self.assertTrue(bench_exec.verify_output(output, "version", environment))

    def test_missing_or_empty_output_is_not_a_success(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "output"
            self.assertFalse(bench_exec.verify_output(output, 0, os.environ))
            output.touch(mode=0o700)
            self.assertFalse(bench_exec.verify_output(output, 0, os.environ))


@unittest.skipUnless(
    hasattr(os, "pidfd_open") or sys.platform == "darwin",
    "requires a process exit event separate from reaping",
)
class TimingBoundaryTests(unittest.TestCase):
    def test_reaping_is_outside_reported_time(self) -> None:
        waitpid = os.waitpid

        def delayed_reap(pid: int, flags: int):
            if flags == 0:
                time.sleep(0.1)
            return waitpid(pid, flags)

        started = time.perf_counter()
        timings = {}
        with mock.patch.object(bench_exec.os, "waitpid", side_effect=delayed_reap):
            wall_ms, code, drained, _ = bench_exec.run(
                [shutil.which("true")], cwd=Path.cwd(), environment=dict(os.environ),
                timings=timings,
            )
        total_ms = (time.perf_counter() - started) * 1000
        self.assertEqual(code, 0)
        self.assertTrue(drained)
        self.assertGreater(total_ms - wall_ms, 80)
        self.assertGreater(timings["post_parent_ms"], 80)
        self.assertAlmostEqual(timings["completion_ms"], wall_ms + timings["post_parent_ms"])

    @unittest.skipUnless(hasattr(os, "fork"), "requires POSIX fork")
    def test_completion_waits_for_orphaned_work(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            timings = {}
            wall_ms, code, drained, _ = bench_exec.run(
                [sys.executable, "-c", "import os,time,pathlib; "
                 "pid=os.fork(); "
                 "os._exit(0) if pid else None; "
                 "time.sleep(.15); pathlib.Path('finished').touch(); os._exit(0)"],
                cwd=directory, environment=dict(os.environ), timings=timings,
            )
            self.assertEqual(code, 0)
            self.assertTrue(drained)
            self.assertTrue((Path(directory) / "finished").exists())
            self.assertGreater(timings["post_parent_ms"], 100)
            self.assertGreater(timings["completion_ms"], wall_ms)

    def test_nonzero_exit_status_is_preserved(self) -> None:
        timings = {"completion_ms": -1}
        wall_ms, code, drained, _ = bench_exec.run(
            ["/bin/sh", "-c", "exit 23"],
            cwd=Path.cwd(), environment=dict(os.environ), timings=timings,
        )
        self.assertGreater(wall_ms, 0)
        self.assertEqual(code, 23)
        self.assertTrue(drained)
        self.assertEqual(timings, {})

    def test_timeout_kills_and_drains_the_process(self) -> None:
        timings = {"completion_ms": -1}
        _, code, drained, diagnostic = bench_exec.run(
            [sys.executable, "-c", "import time; time.sleep(5)"],
            cwd=Path.cwd(), environment=dict(os.environ), timeout=0.05,
            timings=timings,
        )
        self.assertNotEqual(code, 0)
        self.assertTrue(drained)
        self.assertIn("timed out", diagnostic)
        self.assertEqual(timings, {})


if __name__ == "__main__":
    unittest.main()
