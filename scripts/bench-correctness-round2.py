#!/usr/bin/env python3
"""Paired instruction-work controls; every produced executable is checked."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import tempfile

import bench_corpus
import bench_env
import bench_exec


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=min(os.sched_getaffinity(0)))
    parser.add_argument('--runs', type=int, default=9)
    parser.add_argument('--workloads', default='w5,w6,w8')
    args = parser.parse_args()
    os.sched_setaffinity(0, {args.cpu})
    arms = {'baseline': args.baseline.resolve(), 'candidate': args.candidate.resolve()}
    workloads = bench_corpus.workloads(bench_corpus.BENCH, bench_corpus.W6_DIR)
    environment = bench_env.cold_link_environment()
    rows = []
    rng = random.Random(733935)
    with tempfile.TemporaryDirectory(prefix='bald-round2-perf-', dir='/dev/shm') as directory:
        root = Path(directory)
        for name in args.workloads.split(','):
            cwd, flags, _, expected = workloads[name]
            for pair in range(args.runs):
                order = list(arms)
                rng.shuffle(order)
                for label in order:
                    output = root / 'image'
                    counters = root / 'counters'
                    command = ['perf', 'stat', '-x,', '-e', 'instructions:u', '-o', str(counters),
                               '--', str(arms[label]), '--no-fork', '--threads=1', *flags, '-o', str(output)]
                    result = subprocess.run(command, cwd=cwd, env=environment, capture_output=True, timeout=120)
                    assert result.returncode == 0, result.stderr.decode(errors='replace')
                    assert bench_exec.verify_output(str(output), expected, environment), (name, label)
                    count = sum(int(line.split(',')[0]) for line in counters.read_text().splitlines()
                                if ',instructions:u,' in line)
                    assert count > 0, counters.read_text()
                    rows.append({'workload': name, 'pair': pair, 'arm': label, 'instructions': count})
                    output.unlink()
    summary = {}
    for name in args.workloads.split(','):
        baseline = statistics.median(r['instructions'] for r in rows if r['workload'] == name and r['arm'] == 'baseline')
        candidate = statistics.median(r['instructions'] for r in rows if r['workload'] == name and r['arm'] == 'candidate')
        summary[name] = {'baseline_median': baseline, 'candidate_median': candidate,
                         'change_percent': (candidate / baseline - 1) * 100}
    report = {'cpu': args.cpu, 'counter': 'instructions:u', 'sha256': {label: hashlib.sha256(path.read_bytes()).hexdigest() for label, path in arms.items()},
              'flags': ['--no-fork', '--threads=1'], 'rows': rows, 'summary': summary}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(report, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
