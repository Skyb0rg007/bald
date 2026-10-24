#!/usr/bin/env python3
"""Balanced shipping-binary controls for Mach-O debug-map repairs."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import time
from bench_stats import balanced_arm_orders, paired_ratio


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('baseline', type=Path)
    parser.add_argument('candidate', type=Path)
    parser.add_argument('report', type=Path)
    parser.add_argument('--rounds', type=int, default=100)
    args = parser.parse_args()
    os.sched_setaffinity(0, [min(os.sched_getaffinity(0))])
    env = dict(os.environ, BALD_CACHE='0')
    report = dict(rounds=args.rounds, binaries={name: hashlib.sha256(path.read_bytes()).hexdigest()
        for name, path in [('base', args.baseline), ('cand', args.candidate)]}, cases=[])
    with tempfile.TemporaryDirectory(prefix='bald-macho-debug-bench-') as d:
        root = Path(d)

        def run(cmd):
            return subprocess.run(list(map(str, cmd)), cwd=root, env=env,
                                  capture_output=True, check=True, timeout=60)

        (root / 'input.c').write_text(''.join(f'int value{i}(void){{return {i};}}\n' for i in range(1000)))
        for stem, debug in [('plain', []), ('debug', ['-g'])]:
            run(['clang', '-target', 'arm64-apple-macos11', '-O1', *debug, '-c', 'input.c', '-o', stem+'.o'])
        binaries = {}
        for arm, source in [('base', args.baseline), ('copy', args.baseline), ('cand', args.candidate)]:
            folder = root / arm
            folder.mkdir()
            binary = folder / 'ld64.lld'
            shutil.copy2(source, binary)
            run(['strip', '--strip-debug', binary])
            binaries[arm] = binary
        for name, flags in [('ordinary', ['-dylib', 'plain.o']),
                            ('debug-native', ['-dylib', 'debug.o']),
                            ('debug-partial', ['-r', 'debug.o'])]:
            def command(arm):
                return [binaries[arm], '--no-fork', '--threads=1', '-arch', 'arm64',
                        '-platform_version', 'macos', '13', '13', '-o', 'out', *flags]
            digests = {}
            for arm in binaries:
                run(command(arm))
                digests[arm] = hashlib.sha256((root/'out').read_bytes()).hexdigest()
            assert len(set(digests.values())) == 1, (name, digests)
            samples = {arm: [] for arm in binaries}
            for order in balanced_arm_orders(list(binaries), args.rounds, 'macho-debug:'+name):
                for arm in order:
                    start = time.perf_counter_ns()
                    run(command(arm))
                    samples[arm].append(time.perf_counter_ns()-start)
            row = dict(case=name, samples_ns=samples, output_sha256=digests,
                       candidate_over_baseline=paired_ratio(samples['base'], samples['cand']),
                       identical_copy_over_baseline=paired_ratio(samples['base'], samples['copy']))
            report['cases'].append(row)
            print(name, row['candidate_over_baseline'], flush=True)
            args.report.parent.mkdir(parents=True, exist_ok=True)
            args.report.write_text(json.dumps(report, indent=2)+'\n')


if __name__ == '__main__':
    main()
