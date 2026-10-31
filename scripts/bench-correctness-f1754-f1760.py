#!/usr/bin/env python3
"""Interleaved timings with unchanged-output checks for F1754–F1760."""
import argparse
import resource
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import sys
import tempfile
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('--iterations', type=int, default=20)
parser.add_argument('--cpu', type=int)
args = parser.parse_args()
if args.cpu is not None:
    os.sched_setaffinity(0, {args.cpu})
bins = [args.baseline.resolve(), args.candidate.resolve()]
rows = {}
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    drivers = []
    for index, binary in enumerate(bins):
        folder = root / str(index)
        folder.mkdir()
        driver = folder / 'ld.lld'
        driver.symlink_to(binary)
        drivers.append(driver)
    source = '.globl _start\n.text\n_start: ret\n' + ''.join(
        f'.section .text.f{i},"ax"\n.globl f{i}\nf{i}: .rept 32\nnop\n.endr\nret\n'
        f'.section .rodata.s{i},"a"\n.quad {i}\n' for i in range(2500))
    (root / 'm.s').write_text(source)
    subprocess.run(['as', 'm.s', '-o', 'm.o'], cwd=root, check=True)
    (root / 'm32.s').write_text('.data\n.Ldata: .long 7\n.text\n.rept 20000\n.long .Ldata\n.endr\n')
    subprocess.run(['as', '--32', 'm32.s', '-o', 'm32.o'], cwd=root, check=True)
    cases = [
        ('final', [], 'm.o', bins),
        ('partial', ['-r'], 'm.o', bins),
        ('gc', ['--gc-sections'], 'm.o', bins),
        ('partial-gc', ['-r', '--gc-sections', '-e', '_start'], 'm.o', bins),
        ('i386-lld-partial', ['-m', 'elf_i386', '-r'], 'm32.o', drivers),
    ]
    for name, flags, obj, executables in cases:
        times = [[], []]
        cpu_times = [[], []]
        hashes = []
        for iteration in range(args.iterations + 2):
            for binary_index in (iteration % 2, 1 - iteration % 2):
                usage = resource.getrusage(resource.RUSAGE_CHILDREN)
                cpu_start = usage.ru_utime + usage.ru_stime
                start = time.perf_counter_ns()
                subprocess.run([str(executables[binary_index]), *flags, obj, '-o', 'out'],
                               cwd=root, check=True, stdout=subprocess.DEVNULL,
                               stderr=subprocess.PIPE, env={**os.environ, 'BALD_CACHE': 'off'},
                               timeout=60)
                elapsed = (time.perf_counter_ns() - start) / 1e6
                usage = resource.getrusage(resource.RUSAGE_CHILDREN)
                cpu_elapsed = (usage.ru_utime + usage.ru_stime - cpu_start) * 1000
                if iteration >= 2:
                    times[binary_index].append(elapsed)
                    cpu_times[binary_index].append(cpu_elapsed)
                if iteration == 0:
                    hashes.append(hashlib.sha256((root / 'out').read_bytes()).hexdigest())
        assert len(set(hashes)) == 1, (name, hashes)
        rows[name] = {'baseline_ms': statistics.median(times[0]),
                      'candidate_ms': statistics.median(times[1]), 'samples': times,
                      'output_sha256': hashes[0], 'cpu_samples': cpu_times,
                      'baseline_cpu_ms': statistics.median(cpu_times[0]),
                      'candidate_cpu_ms': statistics.median(cpu_times[1])}
print(json.dumps(rows, indent=2))
