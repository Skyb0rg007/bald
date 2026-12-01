#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Unit checks for isolated partial-link size/performance measurements."""
import json
import os
from pathlib import Path
import runpy
import tempfile
import unittest
from unittest.mock import patch

from script_support import expand_response_files, load_script

bench = load_script('bench-wasm-partial-size.py', 'bench')


class Tests(unittest.TestCase):
    def test_partial_driver_defers_synthetic_constructor_export(self):
        for export in (['--export=__wasm_call_ctors'], ['--export', '__wasm_call_ctors']):
            with self.subTest(export=export), tempfile.TemporaryDirectory() as tmp:
                source = Path(tmp)/'input.o'
                source.write_bytes(b'\0asm\1\0\0\0')
                calls = []
                arguments = [str(source), *export, '--export=user_root', '--no-stack-first',
                             '--global-base=1024', '-o', str(Path(tmp)/'out.wasm')]
                driver = Path(__file__).with_name('wasm-partial-driver.py')
                with patch.dict(os.environ, {'BALD_REAL_LINKER': '/linker'}), \
                     patch('sys.argv', [str(driver), *arguments]), \
                     patch('subprocess.run', side_effect=lambda command, **kwargs: calls.append(command)):
                    runpy.run_path(str(driver), run_name='__main__')
                partial, final = calls
                self.assertIn('-r', partial)
                self.assertIn('--export-if-defined=__wasm_call_ctors', partial)
                self.assertNotIn('__wasm_call_ctors', partial)
                self.assertNotIn('--export=__wasm_call_ctors', partial)
                self.assertIn('--export=user_root', partial)
                self.assertIn('--export=user_root', final)
                for flag in ('--no-stack-first', '--global-base=1024'):
                    self.assertNotIn(flag, partial)
                    self.assertIn(flag, final)
                self.assertEqual(final[:3], ['/linker', '-flavor', 'wasm'])
                self.assertEqual(final[3:-1], [*export, '--export=user_root', '--no-stack-first',
                                             '--global-base=1024', '-o', str(Path(tmp)/'out.wasm')])

    def test_response_expansion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'inner').write_text('"an input.o" --threads=2')
            (root/'outer').write_text('@'+str(root/'inner')+' -r')
            self.assertEqual(list(expand_response_files(['@'+str(root/'outer')])),
                             ['an input.o', '--threads=2', '-r'])

    def test_capture_preserves_inputs_and_identifies_combined(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            source = root/'source.o'
            source.write_bytes(b'input')
            combined = root/'combined.o'
            environment = {'BALD_SIZE_CAPTURE': tmp, 'BALD_SIZE_REAL': '/linker'}
            with patch.dict(os.environ, environment), patch.object(bench.os, 'execv') as execute:
                with patch.object(bench.sys, 'argv', ['shim', '-r', str(source), '-o', str(combined)]):
                    bench.capture()
                execute.assert_called_once_with('/linker', ['/linker', '-r', str(source), '-o', str(combined)])
                combined.write_bytes(b'partial')
                with patch.object(bench.sys, 'argv', ['shim', str(combined), '-o', str(root/'out.wasm')]):
                    bench.capture()
            partial = json.loads((root/'partial.json').read_text())
            final = json.loads((root/'final.json').read_text())
            self.assertEqual(Path(partial['arguments'][1]).read_bytes(), b'input')
            self.assertEqual(final['arguments'], ['{combined}', '-o', '{output}'])

    def test_stage_measurement_and_control(self):
        with tempfile.TemporaryDirectory() as tmp:
            stages = {'partial': {'arguments': ['-r', '-o', '{output}']},
                      'final': {'arguments': ['{combined}', '-o', '{output}']}}
            calls = []

            def run(command, **kwargs):
                if command[0] == 'perf':
                    Path(command[command.index('-o')+1]).write_text('123,,instructions:u,1,100.00\n')
                    command = command[command.index('--')+1:]
                calls.append(command)
                output = Path(command[command.index('-o')+1])
                output.write_bytes(b'output')

            with patch.object(bench.subprocess, 'run', side_effect=run):
                report = bench.measure(stages, Path('/linker'), Path(tmp), {}, 3, 3, Path('/baseline'))
            for name, stages in report['commands'].items():
                self.assertEqual('--merge-data-segments' in stages['partial'], name != 'after')
                self.assertNotIn('--merge-data-segments', stages['final'])
                self.assertEqual(stages['partial'][0], '/linker' if name == 'after' else '/baseline')
            for result in report['results'].values():
                self.assertEqual(result['combined']['instructions'], [246]*3)
                self.assertEqual(result['combined']['elapsed_seconds'],
                                 [x+y for x, y in zip(result['partial']['elapsed_seconds'],
                                                     result['final']['elapsed_seconds'])])
            self.assertEqual(len(calls), 3*3*3*2+2)
            self.assertTrue(report['same_policy_output_verified'])

    def test_rejects_unstable_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            stages = {'partial': {'arguments': ['-r', '-o', '{output}']},
                      'final': {'arguments': ['{combined}', '-o', '{output}']}}
            count = 0

            def run(command, **kwargs):
                nonlocal count
                count += 1
                Path(command[command.index('-o')+1]).write_bytes(str(count).encode())

            with patch.object(bench.subprocess, 'run', side_effect=run):
                with self.assertRaisesRegex(RuntimeError, 'unstable output'):
                    bench.measure(stages, Path('/linker'), Path(tmp), {}, 3, 3)

    def test_direct_measurement_has_no_partial_stage_or_policy_flag(self):
        with tempfile.TemporaryDirectory() as tmp:
            stages = {'final': {'arguments': ['input.o', '-o', '{output}']}}

            def run(command, **kwargs):
                if command[0] == 'perf':
                    Path(command[command.index('-o')+1]).write_text('123,,instructions:u,1,100.00\n')
                    command = command[command.index('--')+1:]
                self.assertNotIn('--merge-data-segments', command)
                Path(command[command.index('-o')+1]).write_bytes(b'output')

            with patch.object(bench.subprocess, 'run', side_effect=run):
                report = bench.measure(stages, Path('/linker'), Path(tmp), {}, 3, 3, Path('/baseline'))
            for result in report['results'].values():
                self.assertEqual(set(result), {'final', 'combined'})
                self.assertEqual(result['combined']['elapsed_seconds'], result['final']['elapsed_seconds'])

    def test_direct_capture_needs_no_partial_record(self):
        with tempfile.TemporaryDirectory() as tmp:
            source = Path(tmp)/'input.o'
            source.write_bytes(b'input')
            environment = {'BALD_SIZE_CAPTURE': tmp, 'BALD_SIZE_REAL': '/linker', 'BALD_SIZE_DIRECT': '1'}
            with patch.dict(os.environ, environment), patch.object(bench.os, 'execv'):
                with patch.object(bench.sys, 'argv', ['shim', str(source), '-o', str(Path(tmp)/'out.wasm')]):
                    bench.capture()
            saved = json.loads((Path(tmp)/'final.json').read_text())
            self.assertNotIn('{combined}', saved['arguments'])
            self.assertEqual(Path(saved['arguments'][0]).read_bytes(), b'input')

    def test_rejects_changed_bytes_under_same_policy(self):
        for direct in (False, True):
            with self.subTest(direct=direct), tempfile.TemporaryDirectory() as tmp:
                stages = {'final': {'arguments': ['input.o', '-o', '{output}']}}
                if not direct:
                    stages = {'partial': {'arguments': ['-r', '-o', '{output}']},
                              'final': {'arguments': ['{combined}', '-o', '{output}']}}

                def run(command, **kwargs):
                    if command[0] == 'perf':
                        Path(command[command.index('-o')+1]).write_text('123,,instructions:u,1,100.00\n')
                        command = command[command.index('--')+1:]
                    output = Path(command[command.index('-o')+1])
                    output.write_bytes(command[0].encode())

                with patch.object(bench.subprocess, 'run', side_effect=run):
                    with self.assertRaisesRegex(RuntimeError, 'changed bytes for the same policy'):
                        bench.measure(stages, Path('/linker'), Path(tmp), {}, 3, 3, Path('/baseline'))

    def test_library_provenance(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'libx.a').write_bytes(b'archive')
            (root/'libx.so').write_bytes(b'stub')
            (root/'unrelated.txt').write_bytes(b'not a library')
            stages = {'partial': {'arguments': ['-L', tmp]},
                      'final': {'arguments': ['-L'+tmp]}}
            snapshot = bench.library_snapshot(stages)
            self.assertEqual(set(snapshot), {str(root/'libx.a'), str(root/'libx.so')})
            (root/'libx.a').write_bytes(b'changed')
            self.assertNotEqual(snapshot, bench.library_snapshot(stages))


if __name__ == '__main__': unittest.main()
