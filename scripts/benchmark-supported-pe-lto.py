#!/usr/bin/env python3
"""Paired ordinary PE native/full/Thin instruction controls after LTO feature changes."""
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
parser.add_argument('--clang', default='clang-18')
parser.add_argument('--library', type=Path, default=Path('/usr/lib/llvm-18/lib/libLTO.so'))
parser.add_argument('--wine', default='/usr/lib/wine/wine64')
args = parser.parse_args()
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=True)
for label, binary in [('baseline', args.baseline), ('candidate', args.candidate)]:
    directory = root / label
    directory.mkdir(exist_ok=True)
    path = directory / 'lld-link'
    if not path.exists():
        path.symlink_to(binary.resolve())
env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='', WINEDEBUG='-all')
(root / 'a.c').write_text('extern int g(int);int mainCRTStartup(void){return g(20)+1;}\n')
(root / 'b.c').write_text('int g(int x){return 2*x;}\n')

def checked(command):
    process = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=90)
    if process.returncode:
        raise RuntimeError((command, process.returncode, process.stderr.decode(errors='replace')))
    return process

report = {'baseline_sha256': hashlib.sha256(args.baseline.read_bytes()).hexdigest(),
          'candidate_sha256': hashlib.sha256(args.candidate.read_bytes()).hexdigest(),
          'metric': 'instructions:u', 'cpu': args.cpu, 'cells': []}
for mode in ['native', 'full', 'thin']:
    objects = []
    for name in ['a', 'b']:
        path = root / f'{name}-{mode}.obj'
        checked([args.clang, '-target', 'x86_64-pc-windows-msvc', '-O2',
                 *([] if mode == 'native' else [f'-flto={mode}']),
                 '-c', root / (name + '.c'), '-o', path])
        objects.append(path)
    image = root / (mode + '.exe')
    commands = {label: [root / label / 'lld-link', '--no-fork', '--threads=1',
                        '/entry:mainCRTStartup', '/subsystem:console', '/nodefaultlib',
                        '/out:' + str(image), *objects, '--lto-library=' + str(args.library)]
                for label in ['baseline', 'candidate']}
    images = []
    for label in ['baseline', 'candidate']:
        checked(commands[label])
        images.append(image.read_bytes())
        result = subprocess.run([args.wine, str(image)], env=env, cwd=root,
                                capture_output=True, timeout=90)
        if result.returncode != 41:
            raise RuntimeError((label, mode, result.returncode, result.stderr))
    if images[0] != images[1]:
        raise AssertionError((mode, 'PE output differs'))
    measurements = []
    order = random.Random(mode)
    for sample in range(args.samples):
        pair = {}
        labels = ['baseline', 'candidate']
        order.shuffle(labels)
        for label in labels:
            log = root / f'{mode}-{sample}-{label}.perf'
            checked(['perf', 'stat', '-x', ';', '-e', 'instructions:u', '-o', log,
                     '--', 'taskset', '-c', str(args.cpu), *commands[label]])
            line = next(line for line in log.read_text().splitlines() if ';instructions:u;' in line)
            pair[label] = int(line.split(';')[0])
        measurements.append(pair)
    paired = statistics.median((p['candidate'] / p['baseline'] - 1) * 100 for p in measurements)
    report['cells'].append({'mode': mode, 'paired_median_percent': paired,
                            'baseline_median': statistics.median(p['baseline'] for p in measurements),
                            'candidate_median': statistics.median(p['candidate'] for p in measurements),
                            'samples': measurements, 'output_sha256': hashlib.sha256(images[0]).hexdigest(),
                            'commands': {key: list(map(str, value)) for key, value in commands.items()}})
    (root / 'performance.json').write_text(json.dumps(report, indent=2) + '\n')
    print(mode, f'{paired:+.4f}%', flush=True)
if any(cell['paired_median_percent'] > 1 for cell in report['cells']):
    raise SystemExit('instruction gate exceeded')
