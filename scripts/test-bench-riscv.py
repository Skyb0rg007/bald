#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Guard target/runtime validation and the two-pass win criterion."""
from pathlib import Path
from contextlib import ExitStack
import io
import json
from types import SimpleNamespace
import tempfile
import unittest
from unittest.mock import patch

from script_support import load_script

MODULE = load_script('bench-riscv.py', 'riscv_bench')
PREP = load_script('prepare-riscv-benchmarks.py', 'riscv_prepare')

class ScorecardTests(unittest.TestCase):
    def test_forking_cannot_hide_cleanup_latency(self):
        arms = {name: [name, '--no-fork'] for name in ('bald', 'before', 'wild', 'mold')}
        arms['lld'] = ['lld']
        MODULE.require_no_fork(arms)
        for name in ('bald', 'before', 'wild', 'mold'):
            for command in ([name], [name, '--no-fork', '--fork']):
                with self.subTest(name=name, command=command), self.assertRaisesRegex(ValueError, 'disable forking'):
                    MODULE.require_no_fork({**arms, name: command})
        MODULE.require_no_fork({**arms, 'bald': ['bald', '--fork', '--no-fork']})
        with self.assertRaisesRegex(ValueError, 'disable forking'):
            MODULE.require_no_fork(arms, [{'arguments': ['--fork']}])
        with self.assertRaisesRegex(ValueError, 'disable forking'):
            MODULE.require_no_fork({**arms, 'wild-pgo': ['wild-pgo']})

    def test_campaign_calls_the_real_measurement_api_for_both_passes(self):
        with tempfile.TemporaryDirectory() as temporary, ExitStack() as stack:
            root = Path(temporary)
            manifest = root/'manifest.json'
            manifest.write_text(json.dumps(dict(schema='bald.riscv.performance', threads=[1, 8, 16],
                cases=[dict(name=name, arguments=[]) for name in MODULE.REQUIRED_CASES],
                runtime=['qemu'], generated_files={})))
            arms = root/'arms.json'
            arms.write_text(json.dumps({name: [name, *([] if name == 'lld' else ['--no-fork'])]
                                       for name in ('bald', 'wild', 'mold', 'lld')}))
            read_text = Path.read_text
            def read(path, *args, **kwargs):
                return 'performance' if str(path).startswith('/sys/devices/system/cpu/') else read_text(path, *args, **kwargs)
            def measurements(commands, output, samples, environment, **kwargs):
                return {name: dict(elapsed_seconds=[1.0]*samples, median_elapsed_seconds=1.0,
                    counter_running_percent=[100.0]*samples, output_sha256='output') for name in commands}
            stack.enter_context(patch('sys.argv', ['bench-riscv', '--manifest', str(manifest),
                '--arms', str(arms), '--directory', str(root/'campaign'), '--threads', '1']))
            stack.enter_context(patch('sys.stdout', io.StringIO()))
            stack.enter_context(patch.object(Path, 'read_text', read))
            stack.enter_context(patch.object(MODULE.os, 'sched_getaffinity', return_value={0}, create=True))
            stack.enter_context(patch.object(MODULE.shutil, 'which', return_value='/tool'))
            stack.enter_context(patch.object(MODULE.bench_manifest, 'linux_host_controls', return_value={}))
            stack.enter_context(patch.object(MODULE.bench_manifest, 'file_identities', return_value={}))
            stack.enter_context(patch.object(MODULE.bench_manifest, 'trace_command_inputs', return_value=(0, '', [])))
            stack.enter_context(patch.object(MODULE, 'preflight', return_value=dict(status='passed', output_sha256='output')))
            stack.enter_context(patch.object(MODULE.subprocess, 'run'))
            measure = stack.enter_context(patch.object(MODULE, 'measure', autospec=True, side_effect=measurements))
            MODULE.main()
            self.assertEqual(measure.call_count, 2*len(MODULE.REQUIRED_CASES))
            report = json.loads((root/'campaign/report.json').read_text())
            self.assertEqual(report['status'], 'completed')
            self.assertEqual([stage['samples'] for stage in report['passes'].values()], [12, 24])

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
        environment = {'LC_ALL': 'C', 'BALD_THREADS': '96', 'RAYON_NUM_THREADS': '96'}
        automatic = MODULE.thread_environment(environment, 0)
        self.assertEqual(automatic, {'LC_ALL': 'C'})
        self.assertEqual(environment['BALD_THREADS'], '96')
        sized = MODULE.thread_environment(automatic, 48)
        self.assertEqual((sized['BALD_THREADS'], sized['RAYON_NUM_THREADS']), ('48', '48'))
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
        changed=MODULE.summarize({'primary':stage(.5),'confirmation':stage(2)},['bald','wild','mold'])
        self.assertEqual([r['classification'] for r in changed],['inconclusive','unavailable'])
        wins=MODULE.summarize({'primary':stage(.5),'confirmation':stage(.6)},['bald','wild','mold'])
        self.assertEqual([r['classification'] for r in wins],['win','unavailable'])

if __name__=='__main__':unittest.main()
