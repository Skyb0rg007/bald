#!/usr/bin/env python3
"""Regression checks for corpus identity, replay safety and comparison eligibility."""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import subprocess
import tempfile
from types import SimpleNamespace
import unittest
from unittest.mock import patch

import windows_app_common as common


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, Path(__file__).with_name(path))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


bench = load('bench_apps', 'bench-windows-apps.py')
probe = load('probe_apps', 'probe-windows-app.py')
capture = load('capture_apps', 'capture-windows-link.py')


class CorpusTests(unittest.TestCase):
    def test_timed_out_link_preserves_attempt_timing_and_log(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            sample_dir = root / 'sample'
            manifest = {'name': 'sqlite', 'arguments': ['/machine:x64'], 'cwd': str(root)}
            with patch.object(bench.subprocess, 'run', side_effect=subprocess.TimeoutExpired('bald', 600)):
                sample = bench.run_sample(manifest, 'bald', root / 'bald.exe', sample_dir,
                                          0, probe, root / 'lldb.exe', root)
            self.assertIn('failure', sample)
            self.assertGreaterEqual(sample['seconds'], 0)
            self.assertTrue((sample_dir / 'link.log').exists())
            self.assertEqual(json.loads((sample_dir / 'sample.json').read_text()), sample)

    def test_prehashed_outputs_are_independently_checked_after_native_validation(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            image = root / 'app.exe'
            image.write_bytes(b'image')
            Path(str(image) + '.pdb').write_bytes(b'pdb')
            before = common.output_artifacts(image)
            manifest = {'name': 'sqlite', 'fixture_directory': str(root),
                        'source': {'directory': str(root)}}
            config = {'file': root / 'source.c', 'line': 1, 'arguments': [],
                      'variables': [], 'patterns': [], 'stack': []}
            process = SimpleNamespace(returncode=0, stdout='', stderr='')
            with patch.object(probe, 'functional_cases', return_value=[{'arguments': [], 'exit_code': 0}]), \
                    patch.object(probe, 'debug_config', return_value=config), \
                    patch.object(probe, 'check_debug'), \
                    patch.object(probe.subprocess, 'run', return_value=process), \
                    patch.object(common, 'output_artifacts', wraps=common.output_artifacts) as hashes:
                result = probe.validate(manifest, image, root, root / 'lldb', root, artifacts=before)
                self.assertTrue(result['passed'])
                self.assertEqual(hashes.call_count, 1)
                Path(str(image) + '.pdb').write_bytes(b'changed')
                with self.assertRaisesRegex(ValueError, 'changed during validation'):
                    probe.validate(manifest, image, root, root / 'lldb', root, artifacts=before)

    def test_blender_runtime_uses_real_directories_and_verifies_cache(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / 'source'
            records = []
            for name in ('blender.crt', 'blender.shared'):
                path = source / name / (name + '.manifest')
                path.parent.mkdir(parents=True)
                path.write_text(name)
                records.append(common.record(path))
            manifest = {'runtime_directory': str(source), 'inputs': records}
            first = root / 'samples/first'
            second = root / 'samples/second'
            made = bench.blender_runtime(manifest, first)
            bench.blender_runtime(manifest, second)
            for item in made:
                path = Path(item['path'])
                self.assertFalse(path.parent.is_symlink())
                self.assertTrue(path.samefile(second / path.relative_to(first)))
            Path(made[0]['path']).write_bytes(b'corrupted runtime')
            with self.assertRaisesRegex(ValueError, 'cache differs'):
                bench.blender_runtime(manifest, root / 'samples/third')

    def test_capture_keeps_library_basename_for_defaultlib_matching(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'python311.lib').write_bytes(b'library')
            with patch.dict('os.environ', {'LIB': '', 'BALD_CAPTURE_PREPARATION': '{}'}):
                capture.capture(['python311.lib'], root, root / 'capture', 'fixture')
            manifest = json.loads((root / 'capture/capture.json').read_text())
            path = Path(manifest['arguments'][0])
            self.assertEqual(path.name, 'python311.lib')
            self.assertEqual(path.read_bytes(), b'library')

    def test_optional_image_artifacts_are_hashed(self):
        with tempfile.TemporaryDirectory() as directory:
            image = Path(directory) / 'app.exe'
            image.write_bytes(b'image')
            Path(str(image) + '.pdb').write_bytes(b'pdb')
            self.assertEqual(len(common.output_artifacts(image)), 2)
            for suffix in ('.lib', '.manifest'):
                Path(str(image) + suffix).write_bytes(suffix.encode())
            before = common.output_artifacts(image)
            self.assertEqual(len(before), 4)
            Path(str(image) + '.manifest').write_bytes(b'changed')
            self.assertNotEqual(before, common.output_artifacts(image))

    def test_execution_order_balances_positions_and_predecessors(self):
        for rounds in [8, 16, 24]:
            orders = bench.comparison_orders(rounds)
            previous = orders[0][-1]
            transitions = Counter()
            positions = Counter()
            for order in orders[1:]:
                self.assertEqual(set(order), set(bench.ARMS))
                for position, arm in enumerate(order):
                    transitions[previous, arm] += 1
                    positions[position, arm] += 1
                    previous = arm
            self.assertEqual(len(transitions), 16)
            self.assertEqual(set(transitions.values()), {rounds // 4})
            self.assertEqual(set(positions.values()), {rounds // 4})
        self.assertEqual(len(bench.comparison_orders(0)), 1)
        for rounds in [-8, 4, 12]:
            with self.assertRaises(ValueError):
                bench.comparison_orders(rounds)

    def test_content_changes_invalidate_corpus(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'input.obj'
            path.write_bytes(b'abcd')
            records = [common.record(path)]
            manifest = dict(schema=common.SCHEMA, prepared=True, inputs=records,
                            input_content_sha256=common.content_identity(records))
            common.verify_inputs(manifest)
            path.write_bytes(b'efgh')
            with self.assertRaisesRegex(ValueError, 'input changed'):
                common.verify_inputs(manifest)

    def test_replay_preserves_semantics_without_inventing_exe_import_library(self):
        values = ['a.obj', '/OUT:old.exe', '/PDB:old.pdb', '/DEBUG:FULL', '/OPT:REF,ICF', '/INCREMENTAL:NO']
        result = common.replay_arguments(values, Path('new.exe'), 'bald')
        self.assertEqual(result, ['a.obj', '/DEBUG:FULL', '/OPT:REF,ICF', '/INCREMENTAL:NO',
                                  '/OUT:new.exe', '/PDB:new.exe.pdb'])
        result = common.replay_arguments(values + ['/IMPLIB:old.lib'], Path('new.exe'), 'lld')
        self.assertIn('/IMPLIB:new.exe.lib', result)

    def test_replay_rejects_unhandled_side_outputs(self):
        for flag in ['/MAP:original.map', '/PDBSTRIPPED:original.pdb', '/LINKREPRO:original', '/INCREMENTAL']:
            with self.subTest(flag=flag), self.assertRaises(ValueError):
                common.replay_arguments([flag], Path('app.exe'), 'bald')

    def test_large_pages_is_explicit_for_both_rad_arms(self):
        for arm, flag in [('rad', '/rad_large_pages:no'), ('rad-large-pages', '/rad_large_pages')]:
            result = common.replay_arguments(['a.obj'], Path('app.exe'), arm)
            self.assertIn(flag, result)
            self.assertIn('/rad_env_lib:no', result)

    def test_response_cycle_and_utf16(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'args.rsp'
            path.write_text('@args.rsp', encoding='utf-16')
            self.assertEqual(common.read_text(path), '@args.rsp')
            with patch.object(common, 'arguments', side_effect=lambda text: text.split()):
                with self.assertRaisesRegex(ValueError, 'cycle'):
                    common.expand(['@args.rsp'], path.parent)

    def test_output_retention_cannot_overwrite(self):
        with tempfile.TemporaryDirectory() as directory:
            with self.assertRaises(FileExistsError):
                bench.run_sample({}, 'bald', Path('bald.exe'), Path(directory), 0, None, None, None)


class ResultTests(unittest.TestCase):
    def test_compiler_probe_checks_success_and_rejection(self):
        cases = probe.functional_cases('clang', Path('fixture with spaces'))
        self.assertEqual([case['exit_code'] for case in cases], [0, 1])
        self.assertIn('ret i32 42', cases[0]['stdout_contains'])
        self.assertIn('BALD_EXPECTED_DIAGNOSTIC', cases[1]['stderr_contains'])
        self.assertEqual(cases[0]['arguments'][-1], str(Path('fixture with spaces/compile.cpp')))

    def test_linker_probe_isolated_output_and_execution(self):
        with self.assertRaises(ValueError):
            probe.functional_cases('lld', Path('fixtures'))
        first = probe.functional_cases('lld', Path('fixtures'), Path('sample one'))
        second = probe.functional_cases('lld', Path('fixtures'), Path('sample two'))
        self.assertNotEqual(first[0]['run_output'], second[0]['run_output'])
        self.assertEqual(first[0]['output_exit_code'], 42)
        self.assertEqual(first[1]['exit_code'], 1)

    def test_blender_python_failure_is_fatal(self):
        case = probe.functional_cases('blender', Path('fixtures'))[0]
        args = case['arguments']
        self.assertEqual(args[args.index('--python-exit-code') + 1], '1')
        self.assertEqual(case['stderr_forbidden'], 'Traceback')

    def samples(self):
        return [dict(arm=arm, round=r, seconds=(r+1)*(1 if arm == 'bald' else 2),
                     validation={'passed': True}) for arm in bench.ARMS for r in range(8)]

    def test_paired_rounds_not_input_order(self):
        result = bench.summarize(list(reversed(self.samples())), 8)
        self.assertEqual(result['rad']['paired_competitor_over_bald'], 2)
        self.assertEqual(result['rad']['paired_ratio_bootstrap_95_percent'], [2, 2])

    def test_slow_samples_remain_visible_in_consistency_statistics(self):
        rows = self.samples()
        for sample in rows:
            sample['seconds'] = 1.0
        rows[0]['seconds'] = 9.0
        rows.append(dict(arm='bald', round=-1, seconds=100.0, validation={'passed': True}))
        result = bench.summarize(rows, 8)['bald']
        self.assertEqual(result['median_seconds'], 1.0)
        self.assertEqual(result['mean_seconds'], 2.0)
        self.assertEqual(result['min_seconds'], 1.0)
        self.assertEqual(result['max_seconds'], 9.0)
        self.assertAlmostEqual(result['sample_stdev_seconds'], 8 ** 0.5)

    def test_missing_failed_duplicate_or_diagnostic_never_competitive(self):
        for kind in ['missing', 'failed', 'duplicate', 'diagnostic']:
            rows = self.samples()
            rad = next(s for s in rows if s['arm'] == 'rad')
            if kind == 'missing': rows.remove(rad)
            if kind == 'failed': rad['validation'] = {'passed': False}
            if kind == 'duplicate': rad['round'] = 1
            result = bench.summarize(rows, 0 if kind == 'diagnostic' else 8)
            self.assertFalse(result['rad']['eligible'])
            self.assertNotIn('paired_competitor_over_bald', result['rad'])

    def test_bald_failure_prevents_paired_claim(self):
        rows = self.samples()
        rows[0]['validation'] = {'passed': False}
        result = bench.summarize(rows, 8)
        self.assertTrue(result['rad']['eligible'])
        self.assertNotIn('paired_competitor_over_bald', result['rad'])

    def test_debug_requires_actual_frame_source_types_values_and_stack(self):
        config = dict(file=Path('main.cpp'), line=10, patterns=[r'\(int\) argc = 3\b'], stack=['Main::setup'])
        valid = 'stop reason = breakpoint 1.1\nframe #0: Main::setup at main.cpp:11\n(int) argc = 3\n'
        probe.check_debug(valid, config, 0)
        for text in [valid.replace('frame #0:', 'Breakpoint 1:'), valid.replace('argc = 3', 'argc = 4'),
                     valid.replace('(int)', '(bool)'), valid.replace('Main::setup', 'unknown'),
                     valid.replace('main.cpp:11', 'main.cpp:99')]:
            with self.assertRaises(ValueError): probe.check_debug(text, config, 0)
        with self.assertRaises(ValueError): probe.check_debug(valid, config, 1)


if __name__ == '__main__':
    unittest.main()
