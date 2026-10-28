#!/usr/bin/env python3
"""Paired enabled unified-LTO instruction controls against working raw plugin options."""
import argparse
import ctypes
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
from correctness_completion_support import elf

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
for label, binary in [('baseline', args.baseline), ('candidate', args.candidate)]:
    directory = root / label
    directory.mkdir(exist_ok=True)
    link = directory / 'bald'
    if not link.exists():
        link.symlink_to(binary.resolve())
(root / 'a.c').write_text('extern int g(int);int f(int x){return g(x)+1;}\n')
(root / 'b.c').write_text('int g(int x){return 2*x;}\n')

def checked(command, env):
    p = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=90)
    if p.returncode:
        raise RuntimeError((command, p.returncode, p.stderr.decode(errors='replace')))
    return p

results = {'baseline_sha256': hashlib.sha256(args.baseline.read_bytes()).hexdigest(),
           'candidate_sha256': hashlib.sha256(args.candidate.read_bytes()).hexdigest(),
           'metric': 'instructions:u', 'samples': args.samples, 'cpu': args.cpu, 'cells': []}
for llvm in args.llvm:
    llvm = llvm.resolve()
    env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
    libdir = llvm.parent / 'x86_64-linux-gnu'
    env['LD_LIBRARY_PATH'] = str(libdir) + os.pathsep + env.get('LD_LIBRARY_PATH', '')
    version = checked([llvm / 'bin/clang', '-dumpversion'], env).stdout.decode().strip()
    for input_mode in ['full', 'thin']:
        objects = []
        for name in ['a', 'b']:
            obj = root / f'{name}-{version}-{input_mode}.o'
            checked([llvm / 'bin/clang', '-O2', '-fPIC', f'-flto={input_mode}', '-funified-lto',
                     '-c', root / f'{name}.c', '-o', obj], env)
            objects.append(obj)
        for mode in ['full', 'thin']:
            name = f'{version}-{input_mode}-{mode}'
            output = root / (name + '.so')
            commands = {}
            for label in ['baseline', 'candidate']:
                flags = [f'--lto={mode}'] if label == 'candidate' else \
                        ['-plugin-opt=unifiedlto', *(['-plugin-opt=thinlto'] if mode == 'thin' else [])]
                commands[label] = [root / label / 'bald', '--no-fork', '--threads=1', '-shared',
                                   *objects, '-plugin', llvm / 'lib/LLVMgold.so', *flags, '-o', output]
            texts = []
            for label in ['baseline', 'candidate']:
                checked(commands[label], env)
                texts.append(elf(output)['sections']['.text'][1])
                checked(['python3', '-c', 'import ctypes,sys;f=ctypes.CDLL(sys.argv[1]).f;'
                         'assert [f(x) for x in (-1,0,20)]==[-1,1,41]', output], env)
            if texts[0] != texts[1]:
                raise AssertionError((name, 'different generated text'))
            measurements = []
            order = random.Random(name)
            for sample in range(args.samples):
                pair = {}
                labels = ['baseline', 'candidate']
                order.shuffle(labels)
                for label in labels:
                    log = root / f'{name}-{sample}-{label}.perf'
                    checked(['perf', 'stat', '-x', ';', '-e', 'instructions:u', '-o', log,
                             '--', 'taskset', '-c', str(args.cpu), *commands[label]], env)
                    line = next(line for line in log.read_text().splitlines() if ';instructions:u;' in line)
                    pair[label] = int(line.split(';')[0])
                measurements.append(pair)
            baseline = statistics.median(p['baseline'] for p in measurements)
            candidate = statistics.median(p['candidate'] for p in measurements)
            paired = statistics.median((p['candidate'] / p['baseline'] - 1) * 100 for p in measurements)
            results['cells'].append({'llvm': version, 'input_mode': input_mode, 'mode': mode,
                                     'baseline_median': baseline, 'candidate_median': candidate,
                                     'paired_median_percent': paired, 'samples': measurements,
                                     'generated_text_sha256': hashlib.sha256(texts[0]).hexdigest(),
                                     'commands': {k: list(map(str, v)) for k, v in commands.items()}})
            (root / 'performance.json').write_text(json.dumps(results, indent=2) + '\n')
            print(name, f'{paired:+.4f}%', flush=True)
if any(cell['paired_median_percent'] > 1 for cell in results['cells']):
    raise SystemExit('instruction gate exceeded')
