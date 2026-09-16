#!/usr/bin/env python3
"""Output/measurement eligibility checks; no performance counters required."""
import importlib.util
from pathlib import Path
import tempfile
import subprocess
import unittest
from unittest.mock import patch

spec = importlib.util.spec_from_file_location('bench', Path(__file__).with_name('bench-wasm-linkers.py'))
bench = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench)


class LinkerBench(unittest.TestCase):
    def test_warmups_remove_previous_output_and_use_selected_environment(self):
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)/'out.wasm'
            output.write_bytes(b'previous arm')
            env = {'ARM': 'selected'}
            def run(command, **kwargs):
                self.assertEqual(command, ['selected-linker'])
                self.assertEqual(kwargs['env'], env)
                self.assertTrue(kwargs['check'])
                self.assertFalse(output.exists())
                output.write_bytes(b'warmup')
            with patch.object(bench.subprocess, 'run', side_effect=run) as mocked:
                bench.warmup(['selected-linker'], output, env, 0)
                mocked.assert_not_called()
                self.assertEqual(output.read_bytes(), b'previous arm')
                bench.warmup(['selected-linker'], output, env, 2)
                self.assertEqual(mocked.call_count, 2)
            with patch.object(bench.subprocess, 'run', side_effect=subprocess.CalledProcessError(1, ['bad'])):
                with self.assertRaises(subprocess.CalledProcessError):
                    bench.warmup(['bad'], output, env, 1)

    def test_explicit_and_default_threads(self):
        args = ['tool', '--threads={threads}', '-o', '{output}']
        self.assertEqual(bench.expand(args, '/out', 8), ['tool', '--threads=8', '-o', '/out'])
        self.assertEqual(bench.expand(args, '/out', 0), ['tool', '-o', '/out'])
        self.assertEqual(bench.expand(['wild', '--thread-count={threads}'], '/out', 0), ['wild'])
        self.assertEqual(bench.expand(['wild', '--thread-count={threads}'], '/out', 96), ['wild', '--thread-count=96'])

    def test_preflight_failures(self):
        ok = {'returncode': 0, 'stdout': '', 'stderr': ''}
        bad = {**ok, 'returncode': 1, 'stderr': 'unsupported'}
        with tempfile.TemporaryDirectory() as tmp:
            out = Path(tmp)/'out.wasm'
            def run(responses, **kwargs):
                with patch.object(bench, 'checked_run', side_effect=responses):
                    return bench.preflight(['linker'], [{'command': ['runtime'], 'stdout': '42\n'}],
                                           out, 2, {}, Path('readobj'), **kwargs)['status']
            self.assertEqual(run([bad]), 'link-failed')
            self.assertEqual(run([ok, {**ok, 'stdout': 'Name: .debug_info'}]), 'output-policy-failed')
            sections = {**ok, 'stdout': 'Segment { Size: 4 } Segment { Size: 8 }'}
            self.assertEqual(run([ok, sections], max_data_segments=1), 'output-policy-failed')
            self.assertEqual(run([ok, sections], debug_policy='require'), 'output-policy-failed')
            self.assertEqual(run([ok, sections, {**ok, 'stdout': '41\n'}]), 'runtime-failed')
            self.assertEqual(run([ok, sections, bad]), 'runtime-failed')

    def test_changed_input_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'input'
            path.write_bytes(b'original')
            saved = {str(path): bench.digest(path)}
            bench.verify_files(saved)
            path.write_bytes(b'changed')
            with self.assertRaisesRegex(RuntimeError, 'input or tool changed'):
                bench.verify_files(saved)

    def test_success_requires_matching_runtime(self):
        ok = {'returncode': 0, 'stdout': '', 'stderr': ''}
        with tempfile.TemporaryDirectory() as tmp:
            output = Path(tmp)/'out.wasm'
            replies = iter([ok, {**ok, 'stdout': 'Segment { Size: 4 }'},
                            {**ok, 'stdout': '42\n'}])
            def fake_run(*args, **kwargs):
                output.write_bytes(b'validated fixture')
                return next(replies)
            with patch.object(bench, 'checked_run', side_effect=fake_run):
                result = bench.preflight(['link'], [{'command': ['runtime'], 'stdout': '42\n'}],
                                         output, 2, {}, Path('readobj'))
            self.assertEqual(result['status'], 'passed')
            self.assertEqual(result['output_sha256'], bench.digest(output))

    def test_timeout_is_not_a_success(self):
        with patch.object(bench.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['tool'], 120)):
            result = bench.checked_run(['tool'], {})
        self.assertIsNone(result['returncode'])
        self.assertIn('timeout', result['stderr'])


if __name__ == '__main__':
    unittest.main()
