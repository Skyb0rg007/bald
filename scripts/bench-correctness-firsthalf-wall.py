#!/usr/bin/env python3
"""Batched matched timing rechecks for first-half ELF instruction controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess
import time
from bench_env import controlled_environment

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('--report', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
p.add_argument('--cpu', type=int, default=27)
p.add_argument('--pairs', type=int, default=15)
p.add_argument('--batch', type=int, default=100)
p.add_argument('--threshold', type=float, default=1.03)
a = p.parse_args()
assert not a.output.exists(), 'retain prior rechecks'
os.sched_setaffinity(0, {a.cpu})
env = controlled_environment()
env['BALD_CACHE'] = 'off'
original = json.loads(a.report.read_text())
result = {'report': str(a.report.resolve()), 'report_sha256': hashlib.sha256(a.report.read_bytes()).hexdigest(),
          'counter': 'wall nanoseconds, supplementary', 'pairs': a.pairs, 'batch': a.batch,
          'selection': 'initial wall_ratio > ' + str(a.threshold), 'rows': []}
for row in original['rows']:
    if row['wall_ratio'] <= a.threshold:
        continue
    assert row['pass']
    samples = {arm: [] for arm in ['baseline', 'candidate']}
    def link(arm):
        proc = subprocess.run(row['commands'][arm], env=env, capture_output=True, timeout=120)
        assert proc.returncode == 0, proc.stderr
    for arm in samples:
        for _ in range(5):
            link(arm)
    for pair in range(a.pairs):
        for arm in (['baseline', 'candidate'] if pair % 2 == 0 else ['candidate', 'baseline']):
            start = time.perf_counter_ns()
            for _ in range(a.batch):
                link(arm)
            samples[arm].append(time.perf_counter_ns() - start)
    ratio = statistics.median(samples['candidate']) / statistics.median(samples['baseline'])
    result['rows'].append({'binary': row['binary'], 'flavor': row['flavor'], 'case': row['case'],
                           'initial_ratio': row['wall_ratio'], 'batch_ns': samples,
                           'ratio': ratio, 'commands': row['commands']})
    a.output.write_text(json.dumps(result, indent=2) + '\n')
    print(row['binary'], row['flavor'], row['case'], ratio, flush=True)
if not result['rows']:
    a.output.write_text(json.dumps(result, indent=2) + '\n')
