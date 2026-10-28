#!/usr/bin/env python3
"""Paired index-only controls against the earlier working PE ThinLTO implementation."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('--output', type=Path, required=True)
parser.add_argument('--samples', type=int, default=15)
parser.add_argument('--cpu', type=int, default=30)
args = parser.parse_args()
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=True)
for label, binary in [('baseline', args.baseline), ('candidate', args.candidate)]:
    directory = root / label
    directory.mkdir(exist_ok=True)
    if not (directory / 'lld-link').exists():
        (directory / 'lld-link').symlink_to(binary.resolve())
env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
(root / 'a.c').write_text('extern int g(int);int mainCRTStartup(void){return g(20)+1;}\n')
(root / 'b.c').write_text('int g(int x){return 2*x;}\n')

def checked(command):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env,
                            capture_output=True, timeout=90)
    if result.returncode:
        raise RuntimeError((command, result.returncode, result.stderr.decode(errors='replace')))
    return result

objects = []
for name in ['a', 'b']:
    path = root / (name + '.obj')
    checked(['clang-18', '-target', 'x86_64-pc-windows-msvc', '-O2', '-flto=thin',
             '-c', root / (name + '.c'), '-o', path])
    objects.append(path)
report = {'baseline_sha256': hashlib.sha256(args.baseline.read_bytes()).hexdigest(),
          'candidate_sha256': hashlib.sha256(args.candidate.read_bytes()).hexdigest(),
          'baseline_scope': 'first working PE index-only implementation, not the original unsupported CLI',
          'metric': 'instructions:u', 'cpu': args.cpu, 'cells': []}
for name in ['index', 'imports', 'prefix', 'suffix']:
    output = root / (name + '.exe')
    flags = ['/thinlto-index-only']
    if name != 'index':
        flags += ['/thinlto-emit-imports-files']
    names = list(objects)
    if name == 'prefix':
        mapped = root / 'mapped'
        flags += ['/thinlto-prefix-replace:' + str(root) + ';' + str(mapped)]
        names = [mapped / path.name for path in objects]
    if name == 'suffix':
        flags += ['/thinlto-object-suffix-replace:.obj;.native.o']
        names = [path.with_suffix('.native.o') for path in objects]
    commands = {label: [root / label / 'lld-link', '--no-fork', '--threads=1',
                        '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib',
                        '/out:' + str(output), '/lldltocache:' + str(root / ('cache-' + name)),
                        *flags, *objects, '--lto-library=/usr/lib/llvm-18/lib/libLTO.so']
                for label in ['baseline', 'candidate']}
    copies = []
    for label in ['baseline', 'candidate']:
        checked(commands[label])
        if output.exists():
            raise AssertionError('index-only stage emitted a PE image')
        outputs = {}
        for path in names:
            outputs[str(path) + '.thinlto.bc'] = Path(str(path) + '.thinlto.bc').read_bytes()
            if name != 'index':
                outputs[str(path) + '.imports'] = Path(str(path) + '.imports').read_bytes()
        copies.append(outputs)
    if copies[0] != copies[1]:
        raise AssertionError((name, 'different index/import outputs'))
    pairs = []
    order = random.Random(name)
    for sample in range(args.samples):
        pair = {}
        labels = ['baseline', 'candidate']
        order.shuffle(labels)
        for label in labels:
            log = root / f'{name}-{sample}-{label}.perf'
            checked(['perf', 'stat', '-x', ';', '-e', 'instructions:u', '-o', log,
                     '--', 'taskset', '-c', str(args.cpu), *commands[label]])
            line = next(line for line in log.read_text().splitlines() if ';instructions:u;' in line)
            pair[label] = int(line.split(';')[0])
        pairs.append(pair)
    paired = statistics.median((pair['candidate'] / pair['baseline'] - 1) * 100 for pair in pairs)
    report['cells'].append({'name': name, 'paired_median_percent': paired, 'samples': pairs,
                            'output_sha256': {key: hashlib.sha256(value).hexdigest()
                                              for key, value in copies[0].items()},
                            'commands': {key: list(map(str, value)) for key, value in commands.items()}})
    (root / 'performance.json').write_text(json.dumps(report, indent=2) + '\n')
    print(name, f'{paired:+.4f}%', flush=True)
if any(cell['paired_median_percent'] > 1 for cell in report['cells']):
    raise SystemExit('instruction gate exceeded')
