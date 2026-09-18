#!/usr/bin/env python3
"""Linker checks versus external program validation; requires Node and Cargo-built bald-wasm."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = str(Path(sys.argv.pop(1) if len(sys.argv) > 1 else 'target/debug/bald-wasm').absolute())
spec = importlib.util.spec_from_file_location('malformed', Path(__file__).with_name('test-wasm-malformed.py'))
f = importlib.util.module_from_spec(spec)
spec.loader.exec_module(f)


def object_bytes(body):
    return (f.MAGIC + f.section(1, b'\x01\x60\0\x01\x7f') +
            f.section(3, b'\x01\0') + f.section(10, b'\x01' + f.blob(body)) +
            f.linking(b'\x01\0\0\0' + f.blob(b'result')))


class LinkContractTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.dir = Path(self.temp.name)
        self.source = self.dir / 'input.o'
        self.output = self.dir / 'output.wasm'

    def link(self, *flags):
        return subprocess.run([BINARY, '--no-entry', '--no-gc-sections', *flags,
                               str(self.source), '-o', str(self.output)],
                              capture_output=True, text=True, timeout=30)

    def test_function_semantics_belong_to_external_validator(self):
        modes = [[], ['--strip-all'], ['--build-id=sha1'], ['-r'], ['--shared'], ['--pie'],
                 ['--compress-relocations', '--strip-all']]
        bodies = [b'\0\x1a\x41\x2a\x0b', b'\0\x42\x2a\x0b',
                  b'\0\x20\x63\x0b', b'\0\x0c\x63\x0b', b'\0\xff\x0b', b'\0\x41\x2a']
        for mode in modes:
            for body in bodies:
                with self.subTest(mode=mode, body=body):
                    self.source.write_bytes(object_bytes(body))
                    result = self.link(*mode)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assert_valid(self.output, False)

    def assert_valid(self, path, expected):
        result = subprocess.check_output([os.environ.get('NODE', 'node'), '-e',
            'console.log(WebAssembly.validate(require("fs").readFileSync(process.argv[1])))',
            str(path)], text=True).strip()
        self.assertEqual(result, str(expected).lower())

    def test_valid_outputs(self):
        self.source.write_bytes(object_bytes(b'\0\x41\x2a\x0b'))
        for mode in [[], ['-r'], ['--shared'], ['--pie'], ['--strip-all'], ['--build-id=sha1']]:
            result = self.link(*mode)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assert_valid(self.output, True)

    def test_object_contract_always_checked(self):
        # These errors are diagnosed by object parsing, independently of the VM verifier.
        wanted = {'invalid-relocation-symbol', 'invalid-relocation-offset',
                  'invalid-defined-function', 'invalid-relocation-type', 'unpadded-relocation'}
        for name, data, _ in f.corpus(False):
            if name not in wanted:
                continue
            self.source.write_bytes(data)
            self.output.write_bytes(b'previous')
            result = self.link()
            self.assertNotEqual(result.returncode, 0, name)
            self.assertNotIn('linked WebAssembly module failed validation', result.stderr)
            self.assertEqual(self.output.read_bytes(), b'previous')

    def test_shared_library_interface_is_checked_but_bodies_are_opaque(self):
        library = self.dir / 'library.so'
        self.source.write_bytes(object_bytes(b'\0\x41\x2a\x0b'))
        def shared(export_index):
            return (f.MAGIC + f.custom('dylink.0', b'\x01\x04\0\0\0\0') +
                    f.section(1, b'\x01\x60\0\x01\x7f') + f.section(3, b'\x01\0') +
                    f.section(7, b'\x01' + f.blob(b'other') + b'\0' + f.u(export_index)) +
                    f.section(10, b'\x01' + f.blob(b'\0\x1a\x41\x2a\x0b')))
        library.write_bytes(shared(0))
        result = self.link('--shared', str(library))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assert_valid(library, False)
        self.assert_valid(self.output, True)
        self.output.write_bytes(b'previous')
        library.write_bytes(shared(99))
        result = self.link('--shared', str(library))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('export index', result.stderr)
        self.assertEqual(self.output.read_bytes(), b'previous')

    def test_default_has_no_validation_phase(self):
        self.source.write_bytes(object_bytes(b'\0' + b'\x01' * (1024 * 1024) + b'\x41\x2a\x0b'))
        for flags in [[], ['--strip-all']]:
            trace = self.dir / 'trace.json'
            result = self.link(*flags, '--threads=4', '--time-trace=' + str(trace))
            self.assertEqual(result.returncode, 0, result.stderr)
            names = [e.get('name', '') for e in json.loads(trace.read_text())['traceEvents']]
            self.assertFalse(any('validation' in name for name in names), names)


if __name__ == '__main__':
    unittest.main()
