#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Checks for bench-cold-inputs.py's eviction and residency helpers."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from script_support import load_script


cold = load_script("bench-cold-inputs.py")


class ColdInputs(unittest.TestCase):
    @unittest.skipUnless(sys.platform.startswith("linux"), "requires Linux page-cache eviction")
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
            [sys.executable, str(script), "--inputs", ".", "--linker", "a=/bin/true",
             "--linker", "a=/bin/false"],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("repeated", result.stderr)


@unittest.skipUnless(sys.platform.startswith('linux'), 'requires mincore and fork')
class ColdInputsTests(unittest.TestCase):
    def test_closed_stdio_descendants_finish_before_next_eviction(self):
        with tempfile.TemporaryDirectory(dir=Path(__file__).parent) as temporary:
            root = Path(temporary)
            if cold.filesystem(root) == 'tmpfs':
                self.skipTest('tmpfs pages cannot be evicted')
            inputs = root / 'inputs' / 'fixture'
            inputs.mkdir(parents=True)
            (inputs / 'rsp').write_bytes(b'')
            (inputs / 'payload').write_bytes(b'x' * (1 << 20))
            for path in inputs.iterdir():
                with path.open('rb') as file:
                    os.fsync(file.fileno())
            linker = root / 'linker'
            linker.write_text(f'#!{sys.executable}\n' + '''import mmap, os, pathlib, sys, time
marker = pathlib.Path(__file__).with_name('active-child')
if marker.exists():
    try:
        os.kill(int(marker.read_text()), 0)
    except ProcessLookupError:
        pass
    else:
        stat = pathlib.Path(f'/proc/{marker.read_text()}/stat')
        try:
            state = stat.read_text().rsplit(')', 1)[1].split()[0]
        except FileNotFoundError:
            pass
        else:
            if state not in ('Z', 'X'):
                raise RuntimeError('previous linker child still alive')
with open('payload', 'rb') as file:
    mapping = mmap.mmap(file.fileno(), 0, access=mmap.ACCESS_READ)
    assert mapping[:] == b'x' * (1 << 20)
    child = os.fork()
    if child == 0:
        for fd in (0, 1, 2):
            os.close(fd)
        time.sleep(0.15)
        os._exit(0)
    marker.write_text(str(child))
    pathlib.Path(sys.argv[sys.argv.index('-o') + 1]).write_bytes(b'linked')
''')
            linker.chmod(0o755)
            report = root / 'report.json'
            args = argparse.Namespace(inputs=root / 'inputs',
                                      arms={'first': str(linker), 'second': str(linker)},
                                      workload=['fixture'], rounds=2, output_root=root / 'out',
                                      json=report, fail_above=None)
            with mock.patch.object(cold, 'parse_args', return_value=args), \
                    mock.patch.object(cold, 'filesystem', return_value='ext4'):
                self.assertEqual(cold.main(), 0)
            data = json.loads(report.read_text())
            self.assertEqual(data['schema'], 'bald.cold-inputs.v2')
            case = data['workloads']['fixture']
            self.assertLessEqual(case['max_resident_fraction'], cold.MAX_RESIDENT_FRACTION)
            self.assertEqual({name: len(times) for name, times in case['seconds'].items()},
                             {'first': 2, 'second': 2})


if __name__ == "__main__":
    unittest.main()
