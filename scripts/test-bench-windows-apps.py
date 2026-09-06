#!/usr/bin/env python3
"""Regression checks for corpus identity, replay safety and comparison eligibility."""
from collections import Counter
import importlib.util
import json
from pathlib import Path
import tempfile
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


class CorpusTests(unittest.TestCase):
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
    def samples(self):
        return [dict(arm=arm, round=r, seconds=(r+1)*(1 if arm == 'bald' else 2),
                     validation={'passed': True}) for arm in bench.ARMS for r in range(8)]

    def test_paired_rounds_not_input_order(self):
        result = bench.summarize(list(reversed(self.samples())), 8)
        self.assertEqual(result['rad']['paired_competitor_over_bald'], 2)
        self.assertEqual(result['rad']['paired_ratio_bootstrap_95_percent'], [2, 2])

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
