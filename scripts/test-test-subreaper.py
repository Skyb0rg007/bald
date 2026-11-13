#!/usr/bin/env python3
"""Exercise exit status, orphan cleanup and cancellation of the test runner."""
import os
from pathlib import Path
import signal
import subprocess
import sys
import tempfile
import time
import unittest

RUNNER = Path(__file__).with_name('test-subreaper.py')


@unittest.skipUnless(sys.platform.startswith('linux'), 'Linux subreaper')
class SubreaperTests(unittest.TestCase):
    def test_preserves_command_exit_status(self):
        result = subprocess.run([sys.executable, RUNNER, sys.executable, '-c',
                                 'import sys; sys.exit(7)'], check=False, timeout=10)
        self.assertEqual(result.returncode, 7)

    def test_waits_for_and_reaps_an_orphaned_grandchild(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'grandchild'
            command = ('import os,time; from pathlib import Path; '
                       'pid=os.fork(); '
                       'Path(os.environ["MARKER"]).write_text(str(pid)) if pid else None; '
                       'time.sleep(0.2) if pid == 0 else None; os._exit(0)')
            subprocess.run([sys.executable, RUNNER, sys.executable, '-c', command],
                           env=dict(os.environ, MARKER=str(marker)), check=True, timeout=10)
            grandchild = int(marker.read_text())
            self.assertGreater(grandchild, 0)
            self.assertFalse(Path(f'/proc/{grandchild}').exists())

    def test_forwards_termination_and_reports_the_signal(self):
        with tempfile.TemporaryDirectory() as directory:
            marker = Path(directory) / 'ready'
            command = ('import time; from pathlib import Path; '
                       f'Path({str(marker)!r}).touch(); time.sleep(60)')
            process = subprocess.Popen([sys.executable, RUNNER, sys.executable, '-c', command])
            try:
                deadline = time.monotonic() + 5
                while not marker.exists() and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(marker.exists(), 'command did not start')
                process.send_signal(signal.SIGTERM)
                self.assertEqual(process.wait(timeout=5), 128 + signal.SIGTERM)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.wait()

    def test_cancellation_during_command_start_is_forwarded(self):
        command = (
            'import importlib.util,os,signal,sys; '
            f'spec=importlib.util.spec_from_file_location("runner",{str(RUNNER)!r}); '
            'runner=importlib.util.module_from_spec(spec); spec.loader.exec_module(runner); '
            'original=runner.subprocess.Popen; '
            'runner.subprocess.Popen=lambda *a,**k: '
            '(os.kill(os.getpid(),signal.SIGTERM),original(*a,**k))[1]; '
            'sys.exit(runner.run([sys.executable,"-c","import time; time.sleep(60)"]))'
        )
        result = subprocess.run([sys.executable, '-c', command], check=False, timeout=10)
        self.assertEqual(result.returncode, 128 + signal.SIGTERM)


if __name__ == '__main__':
    unittest.main()
