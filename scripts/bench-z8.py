#!/usr/bin/env -S uv run --managed-python --script
"""Paired cold-link and script-scaling screen for Z8 repairs."""
import argparse
import hashlib
import json
import math
import os
from pathlib import Path
import random
import shutil
import statistics
import subprocess
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('--pairs', type=int, default=60)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--large-pairs', type=int, help='Pairs for the 2,000-section cases')
args = parser.parse_args()
cpu = min(os.sched_getaffinity(0))
os.sched_setaffinity(0, {cpu})
env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
rng = random.Random(20261023)
results = {'cpu': cpu, 'pairs': args.pairs, 'large_pairs': args.large_pairs, 'binaries': {}, 'cases': {}}
with tempfile.TemporaryDirectory(prefix='bald-z8-perf-') as directory:
    root = Path(directory)
    binaries = {}
    for label, source in [('baseline', args.baseline), ('candidate', args.candidate)]:
        path = root / label / 'bald'
        path.parent.mkdir()
        shutil.copy2(source, path)
        (path.parent / 'ld.lld').symlink_to('bald')
        binaries[label] = path
        results['binaries'][label] = {'path': str(source.resolve()),
            'sha256': hashlib.file_digest(source.open('rb'), 'sha256').hexdigest()}

    def run(command):
        subprocess.run(list(map(str, command)), cwd=root, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=60)

    (root / 'tiny.s').write_text('.text\n.globl _start\n_start: ret\n'
        '.data\n.globl datum\ndatum: .quad _start\n.section .note.GNU-stack,"",@progbits\n')
    (root / 'dense.s').write_text((root / 'tiny.s').read_text() + ''.join(
        f'.section .data.s{i},"aw",@progbits\n.quad datum\n' for i in range(2000)))
    for fixture in ['tiny', 'dense']:
        run(['clang', '-c', fixture + '.s', '-o', fixture + '.o'])
    cases = {
        'tiny': (False, ['tiny.o']),
        'dense': (False, ['dense.o']),
        'shared': (False, ['-shared', 'dense.o']),
        'pie': (False, ['-pie', 'dense.o']),
    }
    for name, assignments in [
        ('reassign', 'value = 0; ' + 'value = value + 1; ' * 500),
        ('forward', ''.join(f'a{i}=a{i+1};' for i in range(500)) + 'a500=0;'),
    ]:
        (root / (name + '.ld')).write_text(assignments + ' SECTIONS { .text 0x10000 : { *(.text) } .data : { *(.data*) } }')
        cases[name] = (False, ['-T', name + '.ld', 'tiny.o'])
    for count in [100, 500, 1000, 2000]:
        name = f'script{count}'
        (root / (name + '.ld')).write_text('SECTIONS { . = 0x10000; .text : { *(.text) } '
            + ''.join(f'.s{i} : {{ QUAD({i}); }} ' for i in range(count))
            + '.data : { *(.data*) } }')
        for lld in [False, True]:
            cases[name + ('-lld' if lld else '-gnu')] = (lld, ['-T', name + '.ld', 'tiny.o'])
    for case, (lld, flags) in cases.items():
        samples = {label: [] for label in binaries}
        logs = []
        count = args.large_pairs if case.startswith('script2000-') and args.large_pairs else args.pairs
        for iteration in range(count + 8):
            labels = list(binaries)
            rng.shuffle(labels)
            pair = {}
            for label in labels:
                binary = binaries[label].parent / 'ld.lld' if lld else binaries[label]
                start = time.perf_counter_ns()
                run([binary, '--no-fork', '--threads=1', *flags, '-o', 'out'])
                pair[label] = (time.perf_counter_ns() - start) / 1e6
            if iteration >= 8:
                for label in pair:
                    samples[label].append(pair[label])
                logs.append(math.log(pair['candidate'] / pair['baseline']))
        boot = sorted(math.exp(statistics.mean(rng.choices(logs, k=len(logs)))) for _ in range(3000))
        result = {'command': flags, 'lld': lld, 'pairs': count, 'samples_ms': samples,
            'median_ms': {label: statistics.median(values) for label, values in samples.items()},
            'paired_geomean_ratio': math.exp(statistics.mean(logs)),
            'bootstrap_95': [boot[75], boot[2925]]}
        results['cases'][case] = result
        print(case, json.dumps({key: value for key, value in result.items()
                               if key not in ['samples_ms', 'command']}), flush=True)
args.output.parent.mkdir(parents=True, exist_ok=True)
args.output.write_text(json.dumps(results, indent=2) + '\n')
