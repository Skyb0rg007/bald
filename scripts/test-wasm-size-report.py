#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["brotli==1.1.0"]
# ///
"""Tests for the read-only application size reporter; requires Python Brotli."""
import hashlib
import json
from pathlib import Path
import runpy
import tempfile
import unittest

measure = runpy.run_path(str(Path(__file__).with_name('report-wasm-sizes.py')))['measure']


class SizeReportTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-size-report-')
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.module = b'\0asm\x01\0\0\0'
        self.manifest = {'status': 'passed', 'expected_runs': 2, 'linkers': {}, 'sources': {}, 'runs': []}
        (self.directory / 'case').mkdir()
        for linker in ('lld', 'bald'):
            (self.directory / 'case' / (linker + '-direct.wasm')).write_bytes(self.module)
            self.manifest['runs'].append({'case': 'case', 'linker': linker, 'partial': False,
                                         'wasm_bytes': len(self.module),
                                         'wasm_sha256': hashlib.sha256(self.module).hexdigest()})

    def run_report(self):
        path = self.directory / 'acceptance.json'
        path.write_text(json.dumps(self.manifest))
        return measure(path)

    def test_deterministic_compression_and_deltas(self):
        first = self.run_report()
        self.assertEqual(first, self.run_report())
        self.assertEqual(first['runs'][1]['delta_vs_lld'], {'raw': 0, 'gzip': 0, 'brotli': 0})
        self.assertEqual((self.directory / 'case/bald-direct.wasm').read_bytes(), self.module)

    def test_rejects_changed_output(self):
        (self.directory / 'case/bald-direct.wasm').write_bytes(self.module + b'changed')
        with self.assertRaisesRegex(ValueError, 'changed since acceptance'):
            self.run_report()

    def test_rejects_incomplete_acceptance(self):
        self.manifest['status'] = 'running'
        with self.assertRaisesRegex(ValueError, 'complete and passed'):
            self.run_report()
        self.manifest['status'] = 'passed'
        self.manifest['expected_runs'] = 3
        with self.assertRaisesRegex(ValueError, 'complete and passed'):
            self.run_report()

    def test_rejects_duplicate_and_missing_reference(self):
        self.manifest['runs'][1] = dict(self.manifest['runs'][0])
        with self.assertRaisesRegex(ValueError, 'duplicate'):
            self.run_report()
        self.manifest['runs'] = self.manifest['runs'][:1]
        self.manifest['runs'][0]['linker'] = 'bald'
        self.manifest['expected_runs'] = 1
        with self.assertRaisesRegex(ValueError, 'missing LLD'):
            self.run_report()


if __name__ == '__main__':
    unittest.main()
