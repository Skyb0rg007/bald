#!/usr/bin/env python3
"""Interleaved one-worker fresh-link timings; production binaries, cache disabled."""
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

binaries = [Path(arg).resolve() for arg in sys.argv[1:3]]
with tempfile.TemporaryDirectory(prefix='bald-f1592-perf-') as directory:
    root = Path(directory)
    for i, binary in enumerate(binaries):
        (root / str(i)).mkdir()
        (root / str(i) / 'ld').symlink_to(binary)
    def run(args):
        subprocess.run(list(map(str, args)), cwd=root, env=dict(os.environ, BALD_CACHE='off'),
                       check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    (root / 'main.s').write_text('.text\n.globl _start\n_start: mov $60,%eax; xor %edi,%edi; syscall\n' +
        ''.join(f'.data\n.globl symbol{i}\nsymbol{i}: .quad {i}\n' for i in range(4000)))
    (root / 'lib.s').write_text('.data\n' + ''.join(
        f'.globl symbol{i}\n.type symbol{i},@object\n.size symbol{i},8\nsymbol{i}: .quad {i}\n' for i in range(4000)))
    (root / 'lib.ver').write_text('V2 { global: *; };')
    (root / 'main.ver').write_text('VX { global: *; };')
    run(['as', 'main.s', '-o', 'main.o'])
    run(['as', 'lib.s', '-o', 'lib.o'])
    run(['ld', '-shared', 'lib.o', '--version-script', 'lib.ver', '-o', 'lib.so'])
    cases = {'static': ['main.o'],
             'dso': ['main.o', 'lib.so'],
             'version_script': ['main.o', 'lib.so', '--version-script', 'main.ver']}
    result = {}
    for name, args in cases.items():
        samples = [[], []]
        for iteration in range(35):
            for index in ([0, 1] if iteration % 2 else [1, 0]):
                start = time.perf_counter_ns()
                run([root / str(index) / 'ld', '--no-fork', '--threads=1', *args, '-o', 'out'])
                elapsed = (time.perf_counter_ns() - start) / 1e6
                if iteration >= 5:
                    samples[index].append(elapsed)
        medians = list(map(statistics.median, samples))
        result[name] = {'baseline_ms': medians[0], 'candidate_ms': medians[1],
                        'candidate_over_baseline': medians[1] / medians[0], 'samples_ms': samples}
    print(json.dumps(result, indent=2))
