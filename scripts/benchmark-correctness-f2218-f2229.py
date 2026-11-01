#!/usr/bin/env python3
"""Balanced GNU PE flag/GC and LLD wrapping controls; matching optimized builds required."""
import os, sys, subprocess, tempfile, time, statistics, json, hashlib, random, shutil
from pathlib import Path
import argparse
parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('report', type=Path)
parser.add_argument('--family', choices=['pe', 'elf'], default='pe')
parser.add_argument('--rounds', type=int, default=100)
parser.add_argument('--valgrind', type=Path)
args = parser.parse_args()
base, candidate, report = (args.baseline.resolve(), args.candidate.resolve(), args.report)
from bench_stats import balanced_arm_orders
os.sched_setaffinity(0, [min(os.sched_getaffinity(0))])
env = dict(os.environ, BALD_CACHE='0')
with tempfile.TemporaryDirectory() as d:
    p = Path(d)
    (p / 'entry.s').write_text('.text\n.globl entry\nentry: ret\n')
    (p / 'many.s').write_text(''.join((f'.section .chunk{i},"dr"\n.long {i}\n' for i in range(10000))))
    if args.family == 'elf':
        (p / 'many.s').write_text('.data\n' + ''.join((f'.globl symbol{i}\nsymbol{i}: .long {i}\n' for i in range(10000))))
    for n in ['entry', 'many']:
        subprocess.run(['clang', '--target=' + ('x86_64-windows-gnu' if args.family == 'pe' else 'x86_64-linux-gnu'), '-c', str(p / (n + '.s')), '-o', str(p / (n + '.o'))], check=True)
    (p / 'script.ld').write_text('SECTIONS { .text : { *(.text) } .tab : { label = .; *(.chunk*) LONG(5) } }')
    cases = {'ordinary': ['entry.o'], 'many-inputs': ['entry.o', 'many.o'], 'script-inputs': ['entry.o', 'many.o', '-T', 'script.ld'], 'gc-inputs': ['entry.o', 'many.o', '--gc-sections']}
    if args.family == 'elf':
        (p / 'script.ld').write_text(''.join((f'assignment{i} = {i};\n' for i in range(10000))))
        cases = {'ordinary': ['entry.o'], 'unused-wrap-many-symbols': ['entry.o', 'many.o', '--wrap=absent'], 'unused-wrap-command-definition': ['entry.o', 'many.o', '--wrap=absent', '--defsym=absent=42'], 'unused-wrap-command-alias': ['entry.o', 'many.o', '--wrap=absent', '--defsym=absent=symbol0'], 'unused-wrap-many-assignments': ['entry.o', '--wrap=absent', '-T', 'script.ld']}
    hashes = {label: hashlib.sha256(binary.read_bytes()).hexdigest() for label, binary in [('baseline', base), ('candidate', candidate)]}
    binaries = {}
    for slot, (label, binary) in enumerate([('baseline', base), ('control', base), ('candidate', candidate)]):
        folder = p / f'arm{slot}'
        folder.mkdir()
        target = folder / ('ld.lld' if args.family == 'elf' else 'x86_64-w64-mingw32-ld')
        shutil.copy2(binary, target)
        binaries[label] = target
    data = {}
    for case, flags in cases.items():
        times = {'baseline': [], 'control': [], 'candidate': []}
        digests = []
        bins = binaries

        def command(arm):
            return [str(bins[arm]), '--no-fork', '--threads=1', *(['-m', 'i386pep'] if args.family == 'pe' else []), '-e', 'entry', '-o', 'out.exe', *flags]

        def run(arm):
            start = time.perf_counter_ns()
            subprocess.run(command(arm), cwd=p, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            return (time.perf_counter_ns() - start) / 1000000.0
        for arm in bins:
            for _ in range(5):
                run(arm)
            digests.append(hashlib.sha256((p / 'out.exe').read_bytes()).hexdigest())
        if case not in ['unused-wrap-command-definition', 'unused-wrap-command-alias']:
            assert len(set(digests)) == 1, (case, digests)
        print('measuring', args.family, case, flush=True)
        for order in balanced_arm_orders(list(bins), args.rounds, 'backlog:' + case):
            for arm in order:
                times[arm].append(run(arm))
        ratios = [b / a for a, b in zip(times['baseline'], times['candidate'])]
        control_ratios = [b / a for a, b in zip(times['baseline'], times['control'])]
        rng = random.Random(2218)
        boot = sorted((statistics.geometric_mean(rng.choices(ratios, k=len(ratios))) for _ in range(10000)))
        matched = [a / b for a, b in zip(times['candidate'], times['control'])]
        rng = random.Random(2218)
        matched_boot = sorted((statistics.geometric_mean(rng.choices(matched, k=len(matched))) for _ in range(10000)))
        data[case] = {'candidate_vs_control_ratio': statistics.geometric_mean(matched), 'candidate_vs_control_bootstrap_95': [matched_boot[250], matched_boot[9750]], 'baseline_median_ms': statistics.median(times['baseline']), 'candidate_median_ms': statistics.median(times['candidate']), 'paired_ratio': statistics.geometric_mean(ratios), 'bootstrap_95': [boot[250], boot[9750]], 'control_ratio': statistics.geometric_mean(control_ratios), 'samples_ms': times}
        if args.valgrind:
            counts = {}
            for arm in ['baseline', 'candidate']:
                counter = p / f'{case}-{arm}.callgrind'
                subprocess.run([str(args.valgrind), '--tool=callgrind', '--quiet', '--cache-sim=no', '--branch-sim=no', '--callgrind-out-file=' + str(counter), *command(arm)], cwd=p, env=env, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                counts[arm] = int(next((line.split()[1] for line in counter.read_text().splitlines() if line.startswith('summary:'))))
            counts['ratio'] = counts['candidate'] / counts['baseline']
            data[case]['instructions'] = counts
    report.parent.mkdir(parents=True, exist_ok=True)
    report.write_text(json.dumps({'family': args.family, 'rounds': args.rounds, 'binaries': hashes, 'cases': data}, indent=2) + '\n')
    print(json.dumps({k: {a: b for a, b in v.items() if a != 'samples_ms'} for k, v in data.items()}, indent=2))
