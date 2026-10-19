#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Capture persistence and contract tests; no performance counters required."""
import json
import importlib.util
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

from wasm_capture import Builder, ROOT
import wasm_capture_applications as applications


class Captures(unittest.TestCase):
    def builder(self, directory):
        return Builder(directory, {'node': sys.executable, 'lld': sys.executable},
                       {'bald': {'command': ['bald-wasm']},
                        'wild': {'command': ['wild'], 'omit_arguments': ['--strip-debug']}})

    def test_retains_ephemeral_inputs_and_expands_nested_response_files(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            capture = directory/'capture'
            capture.mkdir()
            obj, library, output = [directory/name for name in ['input.o', 'lib.a', 'output.o']]
            obj.write_bytes(b'object')
            library.write_bytes(b'archive')
            output.write_bytes(b'old output must not be captured')
            nested = directory/'nested.rsp'
            nested.write_text(json.dumps(str(library)))
            response = directory/'input.rsp'
            response.write_text(f'{json.dumps(str(obj))} @{nested} -o {output}')
            linker = directory/'linker'
            linker.write_text('#!'+sys.executable+'\nimport sys\nfrom pathlib import Path\n'
                              'a=sys.argv[1:]; i=a.index("-o");'
                              'Path(a[i+1]).write_bytes(b"".join(Path(p).read_bytes() for p in a[:i]))\n')
            linker.chmod(0o755)
            subprocess.run([sys.executable, str(ROOT/'fixtures/wasm-bench/capture-link.py'), '@'+str(response)],
                           env={**os.environ, 'WASM_CAPTURE_DIRECTORY': str(capture),
                                'WASM_CAPTURE_LINKER': str(linker)}, check=True)
            self.assertEqual(output.read_bytes(), b'objectarchive')
            arguments = json.loads((capture/'arguments.json').read_text())
            obj.unlink()
            library.unlink()
            response.unlink()
            nested.unlink()
            self.assertEqual([Path(p).read_bytes() for p in arguments[:2]], [b'object', b'archive'])
            self.assertEqual(arguments[2:], ['-o', str(output)])
            self.assertEqual(len(list(capture.glob('*.o'))), 1)

    def test_application_keeps_compiler_entry_and_export_policy_for_every_arm(self):
        with tempfile.TemporaryDirectory() as temporary:
            directory = Path(temporary)
            builder = self.builder(directory)
            folder = directory/'capture'
            folder.mkdir()
            args = ['-flavor', 'wasm', '--entry=_start', '--export=main', '--strip-debug', '-o', 'output.wasm']
            (folder/'arguments.json').write_text(json.dumps(args))
            applications.add_application(builder, 'rust-ripgrep', folder, 'ripgrep')
            case = builder.cases[-1]
            self.assertEqual(case['arguments']['bald'], [*args[2:5], '--threads={threads}'])
            self.assertEqual(case['arguments']['wild'], [*args[2:4], '--threads={threads}'])
            self.assertTrue(all('--export=result' not in argv for argv in case['arguments'].values()))
            self.assertEqual(case['checks'][0]['stdout'], 'ripgrep=ok\n')

    def test_partial_check_finalizes_the_measured_object_outside_timing(self):
        with tempfile.TemporaryDirectory() as temporary:
            builder = self.builder(Path(temporary))
            builder.add('partial', ['input.o'], 42, partial=True)
            case = builder.cases[-1]
            self.assertEqual(case['arguments']['bald'], ['-r', '--strip-debug', 'input.o', '--threads={threads}'])
            self.assertEqual(case['checks'][0]['command'], [sys.executable,
                str(ROOT/'fixtures/wasm-bench/check-partial.py'), sys.executable,
                sys.executable, str(ROOT/'fixtures/wasm-bench/check.cjs'), '{output}', '42'])

    def test_offline_sources_fail_closed_when_missing_or_corrupted(self):
        with tempfile.TemporaryDirectory() as temporary:
            builder = self.builder(Path(temporary))
            builder.offline = True
            with self.assertRaisesRegex(ValueError, 'offline source archive missing'):
                builder.source('application', 'https://invalid.example/source', 'expected')
            archive = builder.directory/'application.tar.gz'
            archive.write_bytes(b'corrupted source')
            with self.assertRaisesRegex(ValueError, 'source checksum mismatch'):
                builder.source('application', 'https://invalid.example/source', 'expected')
            self.assertFalse((builder.directory/'application-source').exists())

    def test_application_contracts_cover_errors_unicode_and_large_inputs(self):
        spec = importlib.util.spec_from_file_location('wasi_checker', ROOT/'fixtures/wasm-bench/check-wasi-app.py')
        checker = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(checker)
        markdown = checker.contracts('pulldown-cmark')
        search = checker.contracts('ripgrep')
        self.assertEqual(len(markdown), 4)
        self.assertGreater(len(markdown[1][1]), 65536)
        self.assertEqual(markdown[-1][2], 1)
        self.assertEqual(search[-1][2:4], (1, ''))
        self.assertIn('αβγ', search[1][3])
        with self.assertRaises(ValueError):
            checker.contracts('unknown')


if __name__ == '__main__':
    unittest.main()
