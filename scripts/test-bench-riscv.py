#!/usr/bin/env python3
"""Guard target/runtime validation and the two-pass win criterion."""
import importlib.util
from pathlib import Path
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

SPEC=importlib.util.spec_from_file_location('riscv_bench',Path(__file__).with_name('bench-riscv.py'))
MODULE=importlib.util.module_from_spec(SPEC);SPEC.loader.exec_module(MODULE)
PREP_SPEC=importlib.util.spec_from_file_location('riscv_prepare',Path(__file__).with_name('prepare-riscv-benchmarks.py'))
PREP=importlib.util.module_from_spec(PREP_SPEC);PREP_SPEC.loader.exec_module(PREP)

class ScorecardTests(unittest.TestCase):
    def test_prepared_corpus_retains_endpoints_and_controls(self):
        # Exercise the generator/consumer contract without a cross toolchain.
        import json
        with tempfile.TemporaryDirectory() as d:
            directory = Path(d) / 'corpus'
            with patch.object(PREP, 'compile_source', return_value=Path('/fixture.o')), \
                 patch.object(PREP, 'driver_arguments', return_value=['/fixture.o']), \
                 patch.object(PREP, 'run', return_value=SimpleNamespace(stdout='test tool\n')):
                PREP.prepare(directory)
            cases = json.loads((directory / 'manifest.json').read_text())['cases']
            MODULE.require_cases(cases)
            self.assertEqual(len(cases), 18)
            names = {case['name'] for case in cases}
            self.assertTrue({'gp-pairs-512', 'gp-pairs-16384', 'gp-pairs-no-relax',
                             'gp-pairs-no-relax-gp', 'archive-256-25pct'} <= names)
            self.assertNotIn('gp-pairs-4096', names)
            with self.assertRaisesRegex(ValueError, 'workloads'):
                MODULE.require_cases(cases + [dict(name='gp-pairs-4096')])

    def test_all_named_workloads_are_required(self):
        cases = [dict(name=name) for name in MODULE.REQUIRED_CASES]
        MODULE.require_cases(cases)
        for invalid in (cases[:-1], cases[:-1]+[cases[0]], cases[:-1]+[dict(name='substitute')]):
            with self.assertRaisesRegex(ValueError, 'workloads'):
                MODULE.require_cases(invalid)

    def test_automatic_clears_prior_width_and_preserves_unrelated_options(self):
        environment = {'LC_ALL': 'C', 'RAYON_NUM_THREADS': '96'}
        automatic = MODULE.thread_environment(environment, 0)
        self.assertEqual(automatic, {'LC_ALL': 'C'})
        self.assertEqual(environment['RAYON_NUM_THREADS'], '96')
        self.assertEqual(MODULE.thread_environment(automatic, 48)['RAYON_NUM_THREADS'], '48')
        for option in ('--threads={threads}', '--thread-count={threads}'):
            command = ['wild', '--no-fork', option, '-m', 'elf64lriscv']
            self.assertEqual(MODULE.thread_command(command, 0), ['wild', '--no-fork', '-m', 'elf64lriscv'])
            self.assertIn(option.replace('{threads}', '96'), MODULE.thread_command(command, 96))

    def test_failed_link_cannot_reuse_a_previous_output(self):
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/'out';output.write_bytes(b'previous valid output')
            with patch.object(MODULE.subprocess,'run',return_value=SimpleNamespace(returncode=1,stderr='bad input')):
                result=MODULE.preflight(['linker'],output,['qemu'],{})
            self.assertEqual(result['status'],'link-failed')
            self.assertFalse(output.exists())

    def test_wrong_machine_is_not_a_comparable_result(self):
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/'out'
            def link(*args,**kwargs):
                output.write_bytes(b'\x7fELF\x02'+bytes(13)+b'\x3e\x00')
                return SimpleNamespace(returncode=0,stderr='')
            with patch.object(MODULE.subprocess,'run',side_effect=link) as run:
                result=MODULE.preflight(['linker'],output,['qemu'],{})
            self.assertEqual(result['status'],'invalid-output')
            self.assertEqual(run.call_count,1)

    def test_runtime_failure_cannot_count_as_a_win(self):
        with tempfile.TemporaryDirectory() as d:
            output=Path(d)/'out'
            def run(command,**kwargs):
                if command[0]=='linker':
                    output.write_bytes(b'\x7fELF\x02'+bytes(13)+b'\xf3\x00')
                    return SimpleNamespace(returncode=0,stderr='')
                return SimpleNamespace(returncode=1,stdout='',stderr='wrong result')
            with patch.object(MODULE.subprocess,'run',side_effect=run):
                result=MODULE.preflight(['linker'],output,['qemu'],{})
            self.assertEqual(result['status'],'runtime-failed')

    def test_a_win_requires_both_passes_and_an_available_competitor(self):
        def value(t):return dict(elapsed_seconds=[t]*12,median_elapsed_seconds=t)
        def stage(t):return dict(cells=[dict(case='example',threads=16,results={'bald':value(t),'wild':value(1)})])
        changed=MODULE.summarize({'primary':stage(.5),'confirmation':stage(2)},['bald','wild','reld'])
        self.assertEqual([r['classification'] for r in changed],['inconclusive','unavailable'])
        wins=MODULE.summarize({'primary':stage(.5),'confirmation':stage(.6)},['bald','wild','reld'])
        self.assertEqual([r['classification'] for r in wins],['win','unavailable'])

if __name__=='__main__':unittest.main()
