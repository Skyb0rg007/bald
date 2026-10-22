#!/usr/bin/env -S uv run --managed-python --script
"""Paired, single-CPU link screen for the final Y correctness repairs."""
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
parser.add_argument('--pairs', type=int, default=100)
parser.add_argument('--output', type=Path, required=True)
args = parser.parse_args()
affinity = os.sched_getaffinity(0)
cpu = min(affinity)
os.sched_setaffinity(0, {cpu})
env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
random.seed(20261022)
results = {'cpu': cpu, 'pairs': args.pairs, 'binaries': {}, 'cases': {}}

with tempfile.TemporaryDirectory(prefix='bald-final-y-perf-') as directory:
    root = Path(directory)
    binaries = {}
    # Compare independent copies with the same basename and directory shape.
    for name, source in [('baseline', args.baseline), ('candidate', args.candidate)]:
        destination = root / name / 'bald'
        destination.parent.mkdir()
        shutil.copy2(source, destination)
        binaries[name] = destination
        results['binaries'][name] = {'path': str(source.resolve()),
                                      'sha256': hashlib.file_digest(source.open('rb'), 'sha256').hexdigest()}

    def run(command):
        subprocess.run(list(map(str, command)), cwd=root, env=env, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)

    fixtures = [
        ('elf', 'x86_64-linux-gnu', '.text\n.globl _start\n_start: ret\n'),
        ('ppc64', 'powerpc64le-linux-gnu', '.abiversion 2\n.text\n.globl _start\n_start: blr\n'),
        ('pe', 'x86_64-windows-msvc', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n'),
    ]
    for name, target, source in fixtures:
        for i in range(2000):
            section = f'.data$s{i},"dw"' if name == 'pe' else f'.data.s{i},"aw",@progbits'
            source += f'.section {section}\n.quad ' + ('mainCRTStartup' if name == 'pe' else '_start') + '\n'
        (root / f'{name}.s').write_text(source)
        run(['clang', '--target=' + target, '-c', f'{name}.s', '-o', f'{name}.o'])
    source = 'int initialized=7; int zeros[1024];\n'
    source += ''.join(f'__attribute__((noinline)) int f{i}(int x) {{ return x+{i}; }}\n' for i in range(500))
    source += 'int get(void) { return initialized + zeros[0]' + ''.join(f'+f{i}(1)' for i in range(500)) + '; }'
    (root / 'wasm.c').write_text(source)
    run(['clang', '--target=wasm32', '-fPIC', '-O1', '-c', 'wasm.c', '-o', 'wasm.o'])
    cases = {
        'elf': ['--no-fork', '--threads=1', 'elf.o'],
        'ppc64': ['--no-fork', '--threads=1', 'ppc64.o'],
        'pe': ['--no-fork', '--threads=1', '-m', 'i386pep', '-e', 'mainCRTStartup', 'pe.o'],
        'pe-pdb': ['--no-fork', '--threads=1', '-m', 'i386pep', '-e', 'mainCRTStartup', '--pdb=out.pdb', 'pe.o'],
        'wasm-pie': ['--wasm', '--threads=1', '--no-entry', '--export=get', '-pie', 'wasm.o'],
    }
    for case, command in cases.items():
        samples = {'baseline': [], 'candidate': []}
        pairs = []
        for iteration in range(args.pairs + 10):
            order = list(binaries)
            random.shuffle(order)
            pair = {}
            for name in order:
                start = time.perf_counter_ns()
                run([binaries[name], *command, '-o', 'out'])
                pair[name] = (time.perf_counter_ns() - start) / 1e6
            if iteration >= 10:
                for name in pair:
                    samples[name].append(pair[name])
                pairs.append(math.log(pair['candidate'] / pair['baseline']))
        median = {name: statistics.median(values) for name, values in samples.items()}
        bootstrap = sorted(math.exp(statistics.mean(random.choices(pairs, k=len(pairs)))) for _ in range(3000))
        result = {'command': command, 'median_ms': median,
                  'median_ratio': median['candidate'] / median['baseline'],
                  'paired_geomean_ratio': math.exp(statistics.mean(pairs)),
                  'bootstrap_95': [bootstrap[75], bootstrap[2925]], 'samples_ms': samples}
        results['cases'][case] = result
        print(case, json.dumps({key: value for key, value in result.items() if key not in ['samples_ms', 'command']}), flush=True)
args.output.parent.mkdir(parents=True, exist_ok=True)
args.output.write_text(json.dumps(results, indent=2) + '\n')
