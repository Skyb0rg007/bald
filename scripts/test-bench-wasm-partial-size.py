#!/usr/bin/env python3
"""Unit checks for isolated partial-link size/performance measurements."""
import importlib.util
import json
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('bench', Path(__file__).with_name('bench-wasm-partial-size.py'))
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class Tests(unittest.TestCase):
    def test_response_expansion(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root/'inner').write_text('"an input.o" --threads=2')
            (root/'outer').write_text('@'+str(root/'inner')+' -r')
            self.assertEqual(list(bench.expand(['@'+str(root/'outer')])),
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
