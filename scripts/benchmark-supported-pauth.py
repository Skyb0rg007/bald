#!/usr/bin/env python3
"""Ordinary AArch64 GOT/absolute controls for authenticated relocation support."""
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
parser.add_argument('output', type=Path)
parser.add_argument('--cpu', type=int, default=24)
parser.add_argument('--samples', type=int, default=15)
args = parser.parse_args()
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=True)
environment = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
binaries = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}


def checked(command):
    result = subprocess.run(list(map(str, command)), cwd=root, env=environment,
                            capture_output=True, timeout=90)
    if result.returncode:
        raise RuntimeError((command, result.returncode, result.stderr.decode(errors='replace')))
    return result


source = '.text\n.globl _start\n_start: bl f42\nmov x8,#93\nsvc #0\n'
for i in range(1000):
    source += (f'.text\n.hidden f{i}\n.globl f{i}\nf{i}:\n'
               f'adrp x8,:got:d{i}\nldr x8,[x8,:got_lo12:d{i}]\nldr x0,[x8]\nret\n'
               f'.data\n.p2align 3\n.hidden d{i}\n.globl d{i}\nd{i}:.quad {i % 100}\n'
               f'.quad f{i}\n')
(root / 'input.s').write_text(source)
report = {'metric': 'instructions:u', 'cpu': args.cpu, 'samples': args.samples,
          'sha256': {name: hashlib.sha256(binary.read_bytes()).hexdigest()
                     for name, binary in binaries.items()}, 'cases': []}
for arch, triple in [('le', 'aarch64-linux-gnu'), ('be', 'aarch64_be-linux-gnu')]:
    obj = root / (arch + '.o')
    checked(['clang-18', '-target', triple, '-c', root / 'input.s', '-o', obj])
    for mode, flags in [('static', ['-static']), ('shared', ['-shared'])]:
        output = root / 'image'

        def command(name):
            return [binaries[name], '--no-fork', '--threads=1', *flags,
                    '-e', '_start', obj, '-o', output]

        images = []
        for name in binaries:
            checked(command(name))
            images.append(output.read_bytes())
            if mode == 'static':
                emulator = 'qemu-aarch64-static' if arch == 'le' else 'qemu-aarch64_be-static'
                result = subprocess.run([emulator, output], capture_output=True, timeout=15)
                assert result.returncode == 42, (arch, name, result.stderr)
        assert images[0] == images[1], (arch, mode, 'ordinary image changed')
        row = {'arch': arch, 'mode': mode,
               'image_sha256': hashlib.sha256(images[0]).hexdigest(), 'pairs': []}
        order = random.Random(arch + mode)
        for sample in range(args.samples):
            names = list(binaries)
            order.shuffle(names)
            pair = {}
            for name in names:
                counter = root / 'counter'
                checked(['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', counter,
                         '--', 'taskset', '-c', str(args.cpu), *command(name)])
                pair[name] = sum(int(line.split(',')[0]) for line in counter.read_text().splitlines()
                                 if ',instructions:u,' in line)
            row['pairs'].append(pair)
        row['median_ratio'] = statistics.median(pair['candidate'] / pair['baseline']
                                               for pair in row['pairs'])
        assert row['median_ratio'] < 1.01, row
        report['cases'].append(row)
        print(arch, mode, row['median_ratio'], flush=True)
(root / 'performance.json').write_text(json.dumps(report, indent=2) + '\n')
