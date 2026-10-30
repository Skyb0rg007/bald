#!/usr/bin/env python3
"""Check that edit-session comparisons use matched commands and valid outputs."""

import importlib.util
import json
import os
from pathlib import Path
import random
import subprocess
import sys
import tempfile
import unittest

HERE = Path(__file__).resolve().parent
SPEC = importlib.util.spec_from_file_location("sessions", HERE / "bench-replace-sessions.py")
sessions = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(sessions)


class SessionTests(unittest.TestCase):
    def test_wrapper_matches_arguments_through_gcc_symlink(self):
        for order in (0, 1):
            with self.subTest(order=order), tempfile.TemporaryDirectory() as tmp:
                root = Path(tmp)
                linker = root / "frozen-linker"
                linker.write_text("#!/usr/bin/env python3\n"
                                  "import json, os, pathlib, sys\n"
                                  "with open(os.environ['PROBE'], 'a') as f:\n"
                                  " f.write(json.dumps([sys.argv[1:], os.environ.get('BALD_CACHE')])+'\\n')\n"
                                  "out = pathlib.Path(sys.argv[sys.argv.index('-o')+1])\n"
                                  "out.write_text('#!/bin/sh\\nexit 0\\n')\n"
                                  "out.chmod(0o755)\n")
                linker.chmod(0o755)
                wrapper = root / "ld"
                wrapper.symlink_to(HERE / "replace-ld.py")
                out, log, probe = (root / name for name in ("out", "rows", "calls"))
                extra = ["--incremental", "--no-fork", "--threads=4"]
                environment = dict(os.environ, HIST_BALD=str(linker), HIST_LOG=str(log),
                                   HIST_EXTRA=" ".join(extra), HIST_ORDER=str(order),
                                   HIST_SMOKE=json.dumps([{"argv": ["OUT"]}]), PROBE=str(probe))
                result = subprocess.run([sys.executable, str(wrapper), "input.o", "-o", str(out)],
                                        env=environment, capture_output=True, text=True)
                self.assertEqual(result.returncode, 0, result.stderr)
                calls = [json.loads(line) for line in probe.read_text().splitlines()]
                self.assertEqual([call[1] for call in calls], [None, "0"] if order == 0 else ["0", None])
                for args, cache in calls:
                    expected_out = str(out) + (".hist-cold" if cache == "0" else "")
                    self.assertEqual(args, ["input.o", "-o", expected_out, *extra, "--stats"])
                row = json.loads(log.read_text())
                self.assertTrue(row["cold_ok"])
                self.assertTrue(row["smoke_same"])
                self.assertFalse(row["smoke_crashed"])
                self.assertEqual(row["extra"], extra)
                self.assertFalse(Path(str(out) + ".hist-cold").exists())

    def test_generic_edit_uses_session_seed(self):
        first = sessions.rust_edit("generic", 1, 12, "    ", random.Random(3))
        random.seed(900)
        self.assertEqual(first, sessions.rust_edit("generic", 1, 12, "    ", random.Random(3)))

    def test_summary_rejects_invalid_comparisons_including_baseline(self):
        for row in ({"cold_ok": False}, {"cold_ok": True, "smoke_same": False},
                    {"cold_ok": True, "smoke_crashed": True}):
            with self.subTest(row=row), tempfile.TemporaryDirectory() as tmp:
                log = Path(tmp) / "rows"
                log.write_text(json.dumps(row) + "\n")
                with self.assertRaisesRegex(RuntimeError, "invalid outputs"):
                    sessions.summarize(str(log))


if __name__ == "__main__":
    unittest.main()
