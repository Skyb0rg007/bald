#!/usr/bin/env python3
"""Paired production ELF controls for Z1; requires the prepared ELF corpus."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile
import time

from bench_env import cold_link_environment
from bench_stats import balanced_arm_orders, paired_ratio


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--corpus', type=Path, default=Path('/workspace/reference/bench'))
    parser.add_argument('--rounds', type=int, default=60)
    parser.add_argument('--valgrind', type=Path)
    args = parser.parse_args()
    corpus = args.corpus.resolve()
    report = dict(binaries={name: dict(path=str(path.resolve()), sha256=hashlib.sha256(path.read_bytes()).hexdigest())
                            for name, path in [('baseline', args.baseline), ('candidate', args.candidate)]},
                  rounds=args.rounds, native=[], instructions=[])
    cases = []
    for n, expected in [(9, 29), (201, 61), (2000, 17)]:
        root = corpus / ('w1' if n == 2000 else f'mid{n}')
        cases.append((f'chain-{n}', [*sorted(root.glob('s*.o')), root / 'main.o'], expected))
    root = corpus / 'archive-density'
    for density in ['01', '100']:
        cases.append((f'archive-{density}', [root / f'main{density}.o', root / 'libmembers.a'],
                      int((root / f'main{density}.expected').read_text())))
    root = corpus / 'cpp-rel'
    cases.append(('cpp-release', [root / 'start.cpp.o', *sorted(root.glob('tu*.cpp.o'))], 26))
    cases.append(('custom-sections', [corpus / 'custom-sections/custom-sections.o'], 23))
    root = corpus / 'dso-rel'
    cases.append(('shared', [*sorted(root.glob('*.o')), '-shared'], int((root / 'score.expected').read_text())))
    env = cold_link_environment()
    allowed = sorted(os.sched_getaffinity(0))
    os.sched_setaffinity(0, allowed[:4])
    with tempfile.TemporaryDirectory(prefix='bald-z1-perf-') as directory:
        root = Path(directory)
        versions = root / 'versions'
        versions.write_text('V1 { global: *; }; V2 { } V1;')
        shared_case = cases[-1]
        cases.append(('shared-versioned', [*shared_case[1], f'--version-script={versions}'], shared_case[2]))
        bins = {}
        for arm, binary in [('base', args.baseline), ('copy', args.baseline), ('cand', args.candidate)]:
            (root / arm).mkdir()
            bins[arm] = root / arm / 'bald'
            shutil.copy2(binary, bins[arm])
            subprocess.run(['strip', '--strip-debug', bins[arm]], check=True)
        output = root / 'out'

        def command(arm, objects, threads):
            return [str(bins[arm]), '--no-fork', f'--threads={threads}', *map(str, objects), '-o', str(output)]

        def verify(name, expected):
            if name.startswith('shared'):
                command = ['python3', '-c', 'import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); '
                           'lib.score.restype=ctypes.c_uint; sys.exit(0 if lib.score()==int(sys.argv[2]) else 1)', str(output), str(expected)]
                want = 0
            else:
                command, want = [str(output)], expected
            result = subprocess.run(command, env=env, capture_output=True, timeout=30)
            assert result.returncode == want, (name, result.returncode, result.stderr)

        for name, objects, expected in cases:
            digests = []
            for arm in bins:
                subprocess.run(command(arm, objects, 1), env=env, check=True, capture_output=True)
                verify(name, expected)
                digests.append(hashlib.sha256(output.read_bytes()).hexdigest())
            assert digests[0] == digests[1], (name, digests)
            # The metadata repair adds GNU's version-name ABS symbols.
            assert name == 'shared-versioned' or len(set(digests)) == 1, (name, digests)
            for threads in [1, 4]:
                samples = {arm: [] for arm in bins}
                for order in balanced_arm_orders(list(bins), args.rounds, f'z1:{name}:{threads}'):
                    for arm in order:
                        start = time.perf_counter_ns()
                        subprocess.run(command(arm, objects, threads), env=env, check=True, capture_output=True)
                        samples[arm].append(time.perf_counter_ns() - start)
                row = dict(case=name, threads=threads, samples_ns=samples,
                           candidate_over_baseline=paired_ratio(samples['base'], samples['cand']),
                           identical_copy_over_baseline=paired_ratio(samples['base'], samples['copy']),
                           output_sha256=dict(zip(bins, digests)), output_identical=len(set(digests)) == 1)
                report['native'].append(row)
                print(name, threads, row['candidate_over_baseline'], flush=True)
            if args.valgrind:
                os.sched_setaffinity(0, allowed[:1])
                counts = {arm: [] for arm in ['base', 'cand']}
                for repeat in range(2):
                    for arm in (['base', 'cand'] if repeat == 0 else ['cand', 'base']):
                        profile = root / 'profile.cg'
                        subprocess.run([str(args.valgrind), '--tool=callgrind', '--fair-sched=yes',
                                        f'--callgrind-out-file={profile}', *command(arm, objects, 1)],
                                       env=env, check=True, capture_output=True, timeout=180)
                        verify(name, expected)
                        counts[arm].append(int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1]))
                report['instructions'].append(dict(case=name, counts=counts))
                os.sched_setaffinity(0, allowed[:4])
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
