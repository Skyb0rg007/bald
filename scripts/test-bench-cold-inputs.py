#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Checks for bench-cold-inputs.py's eviction and residency helpers."""

from __future__ import annotations

import os
import subprocess
import tempfile
import unittest
from pathlib import Path

from script_support import load_script


cold = load_script("bench-cold-inputs.py")


class ColdInputs(unittest.TestCase):
    def test_eviction_empties_the_page_cache(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as directory:
            if cold.filesystem(Path(directory)) == "tmpfs":
                self.skipTest("tmpfs pages cannot be evicted")
            nested = Path(directory, "inputs", "obj")
            nested.mkdir(parents=True)
            data = nested / "a.o"
            data.write_bytes(os.urandom(4 << 20))
            os.sync()
            data.read_bytes()
            files = cold.input_files(Path(directory))
            self.assertEqual(files, [data])
            cached, total = cold.resident(files)
            self.assertEqual(total, 4 << 20)
            self.assertGreater(cached, 0)
            cold.evict(files)
            cached, _ = cold.resident(files)
            self.assertLessEqual(cached / total, cold.MAX_RESIDENT_FRACTION)

    def test_arms_need_distinct_names(self):
        script = Path(__file__).with_name("bench-cold-inputs.py")
        result = subprocess.run(
            ["python3", str(script), "--inputs", ".", "--linker", "a=/bin/true",
             "--linker", "a=/bin/false"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("repeated", result.stderr)


if __name__ == "__main__":
    unittest.main()
