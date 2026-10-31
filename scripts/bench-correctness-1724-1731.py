#!/usr/bin/env python3
"""Interleave full-link timings on a symbol/relocation-heavy ELF fixture."""
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

binaries = [Path(p).resolve() for p in sys.argv[1:3]]
env = {**os.environ, 'BALD_CACHE': '0', 'RAYON_NUM_THREADS': '1'}
with tempfile.TemporaryDirectory() as tmp:
    d = Path(tmp)
    objects = []
    for i in range(32):
        s = d / f'{i}.s'
        s.write_text('.text\n' + ''.join(
            f'.globl f{i}_{j}\nf{i}_{j}: mov $1,%eax; ret\n' for j in range(512))
            + '.data\n' + ''.join(f'.quad f{i}_{j}\n' for j in range(512)))
        o = s.with_suffix('.o')
        subprocess.run(['as', str(s), '-o', str(o)], check=True)
        objects.append(str(o))
    times = [[], []]
    for iteration in range(24):
        for index in ([0, 1] if iteration % 2 == 0 else [1, 0]):
            command = [str(binaries[index]), '--no-fork', '-e', 'f0_0', *objects, '-o', str(d / 'out')]
            start = time.perf_counter()
            subprocess.run(command, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            elapsed = time.perf_counter() - start
            if iteration >= 4:
                times[index].append(elapsed)
    medians = [statistics.median(t) for t in times]
    print(json.dumps({'fixture': '32 objects, 16384 functions and absolute relocations',
                      'iterations': 20, 'threads': 1, 'cache': False,
                      'baseline_seconds': medians[0], 'candidate_seconds': medians[1],
                      'candidate_over_baseline': medians[1] / medians[0]}, indent=2))
