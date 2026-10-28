#!/usr/bin/env python3
"""Match BB-map feature work against an already-working raw LLVMgold option."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import re
import statistics
import subprocess
import time

from bench_env import cold_link_environment
from correctness_bb_addr_map import validate
from correctness_completion_support import elf


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('--llvm', type=Path, action='append', required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=15)
    parser.add_argument('--cpu', type=int, default=24)
    args = parser.parse_args()
    root = args.output.resolve()
    root.mkdir(parents=True, exist_ok=True)
    os.sched_setaffinity(0, {args.cpu})
    environment = cold_link_environment()
    libraries = [path.resolve().parent.parent / 'lib/x86_64-linux-gnu' for path in args.llvm]
    environment['LD_LIBRARY_PATH'] = os.pathsep.join(str(path) for path in libraries if path.is_dir())
    environment['DEBUGINFOD_URLS'] = ''
    binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    report = {'counter': 'instructions:u', 'samples': args.samples, 'cpu': args.cpu,
              'environment': {key: environment.get(key) for key in
                              ('BALD_CACHE', 'LD_LIBRARY_PATH', 'LD_PRELOAD', 'MALLOC_CONF')},
              'harness_sha256': digest(Path(__file__)),
              'binaries': {arm: {'path': str(path), 'sha256': digest(path)}
                           for arm, path in binaries.items()},
              'tools': [], 'rows': [],
              'limits': ['Warm executable/filesystem pages; cold Bald cache; one thread; pinned CPU.',
                         'Enabled work compares equivalent maps, not a failed or map-disabled baseline.',
                         'Map and text bytes must match across arms; the exported function is executed.',
                         'Separate direct-process times are retained; noisy latency is not the gate.']}

    def run(command):
        result = subprocess.run(list(map(str, command)), cwd=root, env=environment,
                                capture_output=True, timeout=120)
        if result.returncode:
            raise RuntimeError((command, result.returncode, result.stderr.decode(errors='replace')))
        return result

    for llvm in args.llvm:
        llvm = llvm.resolve()
        compiler = llvm / 'bin/clang'
        plugin = llvm / 'lib/LLVMgold.so'
        major = int(run([compiler, '-dumpversion']).stdout.decode().split('.')[0])
        report['tools'].append({'major': major, 'compiler': str(compiler), 'compiler_sha256': digest(compiler),
                                'plugin': str(plugin), 'plugin_sha256': digest(plugin)})
        folder = root / str(major)
        folder.mkdir(exist_ok=True)
        source = folder / 'input.c'
        source.write_text('__attribute__((noinline)) int f(int x){return x+1;}\n')
        for mode in ('full', 'thin'):
            obj = folder / (mode + '.o')
            run([compiler, '-O2', '-flto=' + mode, '-fPIC', '-c', source, '-o', obj])
            for spelling in ('legacy', 'replacement'):
                commands, outputs, facts = {}, {}, {}
                for arm, binary in binaries.items():
                    output = folder / 'out.so'
                    outputs[arm] = output
                    if arm == 'baseline':
                        feature = ['-plugin-opt=' + ('-basic-block-sections=labels' if major < 20
                                                     else '-basic-block-address-map')]
                    else:
                        feature = ['--lto-basic-block-sections=labels' if spelling == 'legacy'
                                   else '--lto-basic-block-address-map']
                    commands[arm] = [binary, '--no-fork', '--threads=1', '-shared', obj,
                                     '-plugin', plugin, *feature, '-o', output]
                    run(commands[arm])
                    sections = elf(output)['sections']
                    assert len(sections['.llvm_bb_addr_map'][1]) > 0
                    validate(output, expected_functions=['f'])
                    facts[arm] = {name: digest_bytes(sections[name][1])
                                  for name in ('.text', '.llvm_bb_addr_map')}
                    run(['python3', '-c', 'import ctypes,sys;f=ctypes.CDLL(sys.argv[1]).f;'
                         'assert [f(x) for x in (-1,0,41)]==[0,1,42]', output])
                assert facts['baseline'] == facts['candidate'], (major, mode, spelling, facts)
                row = {'llvm': major, 'mode': mode, 'spelling': spelling, 'output_facts': facts,
                       'input_sha256': digest(obj),
                       'commands': {arm: list(map(str, command)) for arm, command in commands.items()},
                       'samples': {arm: [] for arm in binaries}}
                orders = [['baseline', 'candidate'], ['candidate', 'baseline']] * ((args.samples + 1) // 2)
                random.Random(f'bbmap:{major}:{mode}:{spelling}').shuffle(orders)
                for order in orders[:args.samples]:
                    for arm in order:
                        counters = root / 'perf.csv'
                        run(['perf', 'stat', '--no-big-num', '-x', ';', '-e', 'instructions:u',
                             '-o', counters, '--', *commands[arm]])
                        match = re.search(r'^(\d+);[^\n]*instructions:u', counters.read_text(), re.M)
                        assert match, counters.read_text()
                        start = time.perf_counter_ns()
                        run(commands[arm])
                        elapsed = time.perf_counter_ns() - start
                        sections = elf(outputs[arm])['sections']
                        assert all(digest_bytes(sections[name][1]) == value
                                   for name, value in facts[arm].items())
                        row['samples'][arm].append({'instructions': int(match[1]), 'direct_ns': elapsed})
                medians = {arm: statistics.median(sample['instructions'] for sample in values)
                           for arm, values in row['samples'].items()}
                row['median_instructions'] = medians
                row['candidate_over_baseline'] = medians['candidate'] / medians['baseline']
                report['rows'].append(row)
                (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
                print(major, mode, spelling, f'{100 * (row["candidate_over_baseline"] - 1):+.4f}%', flush=True)
    assert all(digest(path) == report['binaries'][arm]['sha256'] for arm, path in binaries.items())
    report['median_ratio_limit'] = 1.01
    report['all_pass'] = all(row['candidate_over_baseline'] <= 1.01 for row in report['rows'])
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(not report['all_pass'])


def digest_bytes(data):
    return hashlib.sha256(data).hexdigest()


if __name__ == '__main__':
    main()
