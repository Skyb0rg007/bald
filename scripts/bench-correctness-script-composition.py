#!/usr/bin/env python3
"""Matched Callgrind controls for script composition and PE section identities."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import tempfile
import time

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('baseline', type=Path)
p.add_argument('candidate', type=Path)
p.add_argument('report', type=Path)
p.add_argument('--samples', type=int, default=3)
p.add_argument('--scale', action='store_true')
p.add_argument('--wall-samples', type=int, default=0)
a = p.parse_args()
binaries = [a.baseline.resolve(), a.candidate.resolve()]
report = dict(counter='Callgrind Ir', samples=a.samples, profile='release/ThinLTO',
              sha256=[hashlib.sha256(b.read_bytes()).hexdigest() for b in binaries],
              environment={'BALD_CACHE': 'off', 'MIMALLOC_PURGE_DELAY': '0'}, cases={})
env = dict(os.environ, **report['environment'])
if a.wall_samples:
    cpu = min(os.sched_getaffinity(0))
    os.sched_setaffinity(0, {cpu})
    report['wall_cpu'] = cpu
with tempfile.TemporaryDirectory(prefix='bald-composition-perf-') as temp:
    root = Path(temp)
    def run(args, environment=env):
        r = subprocess.run(list(map(str, args)), cwd=root, env=environment, capture_output=True, timeout=180)
        assert r.returncode == 0, (args, r.stderr.decode(errors='replace'))
        return r
    (root / 'e.s').write_text('.text\n.globl entry\nentry: ret\n.data\n.quad 3\n')
    run(['clang', '-c', 'e.s', '-o', 'e.o'])
    run(['clang', '--target=x86_64-w64-windows-gnu', '-c', 'e.s', '-o', 'p.o'])
    (root / 'assign.ld').write_text('value = 7;')
    (root / 'many.ld').write_text('\n'.join(f'x{i} = {i};' for i in range(512)))
    (root / 'include.ld').write_text('INCLUDE assign.ld')
    (root / 'full.ld').write_text('SECTIONS { . = 0x140001000; .text : { *(.text) } .data : { *(.data) } }')
    cases = {
        'elf-plain': ('ld', ['e.o', '-e', 'entry']),
        'elf-numeric': ('ld', ['e.o', '-e', 'entry', '--defsym=value=7']),
        'elf-assignments': ('ld', ['e.o', '-e', 'entry', 'assign.ld', '--defsym=other=8']),
        'elf-large-script': ('ld', ['e.o', '-e', 'entry', '-T', 'many.ld']),
        'lld-include': ('ld.lld', ['e.o', '-e', 'entry', '-T', 'include.ld']),
        'lld-remap-include': ('ld.lld', ['e.o', '-e', 'entry', '-T', 'include.ld', '--remap-inputs=assign.ld=assign.ld']),
        'pe-plain': ('ld', ['-m', 'i386pep', 'p.o', '-e', 'entry', '--no-insert-timestamp']),
        'pe-assignments': ('ld', ['-m', 'i386pep', 'p.o', '-e', 'entry', 'assign.ld', '--no-insert-timestamp']),
        'pe-full-script': ('ld', ['-m', 'i386pep', 'p.o', '-e', 'entry', '-T', 'full.ld', '--no-insert-timestamp']),
    }
    for arm, binary in enumerate(binaries):
        d = root / str(arm)
        d.mkdir()
        for driver in ['ld', 'ld.lld']:
            (d / driver).symlink_to(binary)
    for name, (driver, options) in cases.items():
        counts = [[], []]
        output = None
        for sample in range(a.samples):
            for arm in ([0, 1] if sample % 2 == 0 else [1, 0]):
                (root / 'out').unlink(missing_ok=True)
                counter = root / 'counter'
                run(['valgrind', '--tool=callgrind', '--collect-jumps=no',
                     '--callgrind-out-file=' + str(counter), root / str(arm) / driver,
                     '--no-fork', '--threads=1', *options, '-o', 'out'])
                counts[arm].append(int(re.search(r'^summary: (\d+)', counter.read_text(), re.M)[1]))
                data = (root / 'out').read_bytes()
                if output is None:
                    output = data
                assert output == data, name
        change = 100 * (statistics.median(counts[1]) / statistics.median(counts[0]) - 1)
        report['cases'][name] = dict(baseline=counts[0], candidate=counts[1], percent_change=change,
                                     passed=change < 1)
        a.report.parent.mkdir(parents=True, exist_ok=True)
        a.report.write_text(json.dumps(report, indent=2) + '\n')
        print(f'{name}: {change:+.3f}%', flush=True)
        if a.wall_samples:
            wall_env = dict(env)
            wall_env.pop('MIMALLOC_PURGE_DELAY', None)
            elapsed = [[], []]
            for sample in range(a.wall_samples):
                for arm in ([0, 1] if sample % 2 == 0 else [1, 0]):
                    (root / 'out').unlink(missing_ok=True)
                    start = time.perf_counter_ns()
                    run([root / str(arm) / driver, '--no-fork', '--threads=1',
                         *options, '-o', 'out'], wall_env)
                    elapsed[arm].append(time.perf_counter_ns() - start)
                    assert (root / 'out').read_bytes() == output, name
            paired = [y / x for x, y in zip(*elapsed)]
            report['cases'][name]['default_allocator_wall_ns'] = elapsed
            report['cases'][name]['wall_paired_median_percent'] = 100 * (statistics.median(paired) - 1)
            a.report.write_text(json.dumps(report, indent=2) + '\n')

    if a.scale:
        report['repeated_pe_sections'] = []
        for count in [0, 32, 128, 512]:
            (root / 'repeat.ld').write_text('SECTIONS { . = 0x140010000; .text : { *(.text) } '
                + ''.join(f'.tab : {{ LONG({i}) }} ' for i in range(count)) + '}')
            samples = []
            for sample in range(a.samples):
                (root / 'out').unlink(missing_ok=True)
                counter = root / 'counter'
                run(['valgrind', '--tool=callgrind', '--collect-jumps=no',
                     '--callgrind-out-file=' + str(counter), root / '1' / 'ld',
                     '--no-fork', '--threads=1', '-m', 'i386pep', '-e', 'entry',
                     '--no-insert-timestamp', '-T', 'repeat.ld', 'p.o', '-o', 'out'])
                samples.append(int(re.search(r'^summary: (\d+)', counter.read_text(), re.M)[1]))
                headers = run(['objdump', '-h', root / 'out']).stdout.decode()
                rows = re.findall(r'\d+\s+\.tab\s+([0-9a-f]+)\s+[0-9a-f]+\s+[0-9a-f]+\s+([0-9a-f]+)', headers)
                assert len(rows) == count
                contents = (root / 'out').read_bytes()
                for index, (size, offset) in enumerate(rows):
                    at = int(offset, 16)
                    assert int(size, 16) == 4 and contents[at:at + 4] == index.to_bytes(4, 'little')
            report['repeated_pe_sections'].append(dict(sections=count, instructions=samples))
            a.report.write_text(json.dumps(report, indent=2) + '\n')
            print(f'repeated PE sections {count}: {statistics.median(samples):.0f} instructions', flush=True)
assert all(c['passed'] for c in report['cases'].values()), a.report
