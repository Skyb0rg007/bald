#!/usr/bin/env python3
"""Test topology, complete coverage and evidence validation without counters."""
import importlib.util
import copy
import json
import tempfile
from pathlib import Path
import unittest

spec = importlib.util.spec_from_file_location('scaling', Path(__file__).with_name('bench-many-core.py'))
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)


class ScalingTests(unittest.TestCase):
    def test_missing_arm_or_fixed_thread_override_cannot_publish(self):
        manifest = {'cases': [{'name': 'tiny', 'arguments': {'bald': ['--threads={threads}'],
                                                            'reld': ['--threads={threads}']}}]}
        arms = {'bald': {'command': ['bald']}, 'reld': {'command': ['reld', '--engine=reld']}}
        m.validate_commands('wasm', manifest, arms)
        with self.assertRaisesRegex(ValueError, 'no command'):
            m.validate_commands('wasm', manifest, {**arms, 'wild': {'command': ['wild']}})
        with self.assertRaisesRegex(ValueError, 'engine'):
            m.validate_commands('wasm', manifest, {**arms, 'reld': {'command': ['reld']}})
        with self.assertRaisesRegex(ValueError, 'placeholder'):
            m.validate_commands('wasm', manifest, {**arms, 'bald': {'command': ['bald', '--threads=8']}})
        with self.assertRaisesRegex(ValueError, 'policy'):
            m.validate_commands('wasm', {**manifest, 'environment': {'RAYON_NUM_THREADS': '8'}}, arms)

    def test_epyc_grid_keeps_smt_and_defaults_separate(self):
        rows = [dict(cpu=i, core=i % 48, socket=0) for i in range(96)]
        configs = m.configurations(rows)
        self.assertEqual([c['threads'] for c in configs], [1, 4, 8, 16, 32, 48, 96, 0])
        for c in configs[:6]:
            self.assertEqual(c['affinity'], list(range(48)))
            self.assertEqual(c['policy'], 'matched-physical')
        self.assertEqual(configs[-2]['policy'], 'matched-smt')
        self.assertEqual(configs[-1]['policy'], 'automatic')
        self.assertEqual(configs[-1]['affinity'], list(range(96)))

    def test_sparse_allowed_cpus_and_repeated_core_ids_across_sockets(self):
        rows = [dict(cpu=2, core=0, socket=0), dict(cpu=6, core=0, socket=1),
                dict(cpu=10, core=0, socket=0), dict(cpu=14, core=1, socket=1)]
        configs = m.configurations(rows)
        self.assertEqual([c['threads'] for c in configs], [1, 3, 4, 0])
        self.assertEqual(configs[0]['affinity'], [2, 6, 14])
        self.assertEqual(configs[-2]['affinity'], [2, 6, 10, 14])

    def test_no_duplicate_smt_row_on_non_smt_host(self):
        configs = m.configurations([dict(cpu=i, core=i, socket=0) for i in range(8)])
        self.assertEqual([c['threads'] for c in configs], [1, 4, 8, 0])

    def test_missing_duplicate_or_wrong_width_cells_fail(self):
        complete = [dict(case=n, threads=32) for n in ('one', 'two')]
        m.validate_cells(complete, ['one', 'two'], 32)
        for bad in (complete[:1], complete + complete[:1], [dict(case='one', threads=16), complete[1]]):
            with self.assertRaisesRegex(ValueError, 'coverage'):
                m.validate_cells(bad, ['one', 'two'], 32)

    def test_failed_guards_retain_complete_grid_and_failed_status(self):
        value = dict(elapsed_seconds=[1.]*12, instructions=[104.]*12,
                     median_elapsed_seconds=1., median_instructions=104.,
                     counter_running_percent=[100.]*12, max_rss_kib=[10.]*3,
                     output_sha256='same-output')
        before = {**value, 'elapsed_seconds': [2.]*12, 'median_elapsed_seconds': 2.,
                  'instructions': [100.]*12, 'median_instructions': 100.}
        configs = [dict(name=f't{t}', threads=t, affinity=[0, 1, 2, 3], policy='matched-physical')
                   for t in (1, 4)]
        manifest = {'cases': [{'name': 'one'}]}
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for config in configs:
                cell = dict(case='one', threads=config['threads'], results={'bald': value, 'before': before})
                report = dict(status='failed', failures=['instruction guard exceeded'],
                              arms=['bald', 'before'], identities={}, affinity=config['affinity'],
                              passes={stage: {'cells': [copy.deepcopy(cell)]}
                                      for stage in ('primary', 'confirmation')})
                directory = root/config['name']
                directory.mkdir()
                (directory/'report.json').write_text(json.dumps(report))
            summary = m.inspect_reports(root, 'riscv', manifest, configs, 12, 12)
            self.assertEqual(summary['status'], 'failed')
            self.assertEqual(summary['cells_per_pass'], 2)
            self.assertEqual(len(summary['failures']), 2)
            self.assertEqual([r['classification'] for r in summary['comparisons']], ['win', 'win'])
            self.assertIn('Qualification failed', m.markdown(summary))
            report['passes']['confirmation']['cells'] = []
            (root/'t4/report.json').write_text(json.dumps(report))
            with self.assertRaises((ValueError, AssertionError)):
                m.inspect_reports(root, 'riscv', manifest, configs, 12, 12)

    def test_incomplete_or_invalid_evidence_cannot_publish(self):
        value = dict(elapsed_seconds=[1.]*12, instructions=[100.]*12,
                     median_elapsed_seconds=1., median_instructions=100.,
                     counter_running_percent=[100.]*12, max_rss_kib=[10.]*3)
        m.validate_samples(value, 12)
        inclusive = {**value, 'total_instructions': [150.]*12,
                     'median_total_instructions': 150., 'total_counter_running_percent': [100.]*12}
        m.validate_samples(inclusive, 12)
        for change in (dict(total_instructions=[150.]*11), dict(median_total_instructions=149.),
                       dict(total_counter_running_percent=[98.]*12)):
            with self.assertRaises(ValueError):
                m.validate_samples({**inclusive, **change}, 12)
        with self.assertRaises(ValueError):
            m.validate_samples({**value, 'median_total_instructions': 150.}, 12)
        for change in (dict(elapsed_seconds=[1.]*11), dict(instructions=[float('nan')]*12),
                       dict(median_elapsed_seconds=2.), dict(counter_running_percent=[98.]*12),
                       dict(max_rss_kib=[])):
            with self.assertRaises(ValueError):
                m.validate_samples({**value, **change}, 12)


if __name__ == '__main__':
    unittest.main()
