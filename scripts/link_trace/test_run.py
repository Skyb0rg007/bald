"""Observer boundary checks using a real fork, independent of either linker."""
import ctypes
import importlib.util
import os
from pathlib import Path
import sys
import tempfile
import unittest

spec = importlib.util.spec_from_file_location("completion_trace_run", Path(__file__).with_name("run.py"))
runner = importlib.util.module_from_spec(spec)
spec.loader.exec_module(runner)


class ObserverTests(unittest.TestCase):
    def test_parent_exit_excludes_but_drain_includes_orphan_cleanup(self):
        self.assertEqual(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0), 0)
        # The original process waits for an explicit completion signal. Its
        # child remains alive for 80 ms after that signal, as forked linkers do.
        source = '''
import os,time
fd=int(os.environ['LINK_TRACE_FD'])
def event(name):
    os.write(fd, f'{time.monotonic_ns()}\\t{os.getpid()}\\t{os.getpid()}\\t0\\t0\\t0\\t{name}\\n'.encode())
event('process_start')
r,w=os.pipe()
pid=os.fork()
if pid:
    os.close(w); os.read(r,1); os._exit(0)
os.close(r)
event('notify_begin'); os.write(w,b'G'); os.close(w)
time.sleep(.08)
event('cleanup_complete'); os._exit(0)
'''
        with tempfile.TemporaryDirectory() as directory:
            result = runner.execute([sys.executable, "-c", source], Path(directory),
                                    dict(os.environ), Path(directory) / "stderr", True)
        self.assertEqual(len(result["exits"]), 2)
        self.assertGreater(result["drained_ms"] - result["caller_ms"], 50)
        events = {event["event"]: event for event in result["events"]}
        self.assertLess(events["notify_begin"]["ns"], result["caller_exit_ns"])
        self.assertGreater(events["cleanup_complete"]["ns"], result["caller_exit_ns"])

    def test_missing_probe_data_is_a_hard_failure(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, "no events"):
                runner.execute(["/bin/true"], Path(directory), dict(os.environ),
                               Path(directory) / "stderr", True)
            self.assertTrue((Path(directory) / "stderr.failed.json").exists())

    def test_nonzero_descendant_is_a_hard_failure(self):
        source = "import os; pid=os.fork(); os._exit(0 if pid else 7)"
        self.assertEqual(ctypes.CDLL(None).prctl(36, 1, 0, 0, 0), 0)
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaisesRegex(RuntimeError, "link failure"):
                runner.execute([sys.executable, "-c", source], Path(directory),
                               dict(os.environ), Path(directory) / "stderr", False)


if __name__ == "__main__":
    unittest.main()
