#!/usr/bin/env python3
"""Interleaved cold-link timing for ordinary and priority-heavy ordering paths."""
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

binaries = [Path(arg).resolve() for arg in sys.argv[1:3]]
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    for i, binary in enumerate(binaries):
        (root/str(i)).mkdir()
        (root/str(i)/'ld').symlink_to(binary)
    results = {}
    for case in ['ordinary', 'numeric-priorities']:
        source = '.globl _start\n.text\n_start: ret\n'
        source += ''.join((f'.section .text.f{i},"ax"\n.byte 0xc3\n' if case == 'ordinary' else f'.section .init_array.{i:05},"aw"\n.quad {i}\n') for i in range(8192))
        (root/'input.s').write_text(source)
        subprocess.run(['as', root/'input.s', '-o', root/'input.o'], check=True)
        samples = [[], []]
        for iteration in range(64):
            for i in ([0, 1] if iteration % 2 else [1, 0]):
                start = time.perf_counter_ns()
                subprocess.run([root/str(i)/'ld', '--no-fork', root/'input.o', '-o', root/'out'], env=dict(os.environ, BALD_CACHE='off'), check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                if iteration >= 4:
                    samples[i].append((time.perf_counter_ns()-start)/1e6)
        medians = [statistics.median(s) for s in samples]
        results[case] = dict(baseline_ms=medians[0], candidate_ms=medians[1], ratio=medians[1]/medians[0], samples_ms=samples)
    print(json.dumps(results, indent=2))
