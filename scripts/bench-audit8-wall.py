#!/usr/bin/env python3
"""Confirm one full-link audit8 cell with randomized A/B and A/A wait4 measurements.

Usage: bench-audit8-wall.py BASELINE CANDIDATE REPORT_JSON [CASE] [PAIRS]
Run only after builds/tests finish. Appends raw per-child wall/CPU/page-fault
measurements to the existing report, checking both measured binary hashes.
"""
import datetime
import hashlib
import json
import os
import pathlib
import random
import statistics
import sys
import time

baseline, candidate, report_name = sys.argv[1:4]
case = sys.argv[4] if len(sys.argv) > 4 else 'macho-got2000'
pairs = int(sys.argv[5]) if len(sys.argv) > 5 else 256
report_path = pathlib.Path(report_name).resolve()
report = json.loads(report_path.read_text())
root = pathlib.Path('/workspace/audit8-performance')
os.chdir(root)
cpus = sorted(os.sched_getaffinity(0))
os.sched_setaffinity(0, {cpus[0]})
env = os.environ.copy()
env.update(BALD_CACHE='0', RAYON_NUM_THREADS='1')
binaries = {'baseline': pathlib.Path(baseline).resolve(),
            'candidate': pathlib.Path(candidate).resolve()}
for arm, binary in binaries.items():
    assert hashlib.sha256(binary.read_bytes()).hexdigest() == report['binary_sha256'][arm]
driver = ('ld64.lld' if case.startswith('macho-') else
          'ld.lld' if case == 'elf-script256' else
          'lld-link' if case == 'pe-symbol256' else 'bald')
output = [f'/out:{root}/image'] if driver == 'lld-link' else ['-o', str(root / 'image')]
commands = {arm: [str(root / arm / driver), '--no-fork', '--threads=1',
                  *report['cases'][case]['arguments'], *output]
            for arm in binaries}
for arm, command in commands.items():
    assert pathlib.Path(command[0]).resolve() == binaries[arm]
devnull = os.open('/dev/null', os.O_WRONLY)
actions = [(os.POSIX_SPAWN_DUP2, devnull, 1), (os.POSIX_SPAWN_DUP2, devnull, 2),
           (os.POSIX_SPAWN_CLOSE, devnull)]


def measure(arm):
    start = time.perf_counter_ns()
    pid = os.posix_spawn(commands[arm][0], commands[arm], env, file_actions=actions)
    _, status, usage = os.wait4(pid, 0)
    elapsed = time.perf_counter_ns() - start
    if os.waitstatus_to_exitcode(status):
        raise RuntimeError(f'{arm} link failed with wait status {status}')
    return {'wall_ns': elapsed, 'cpu_ns': round((usage.ru_utime + usage.ru_stime) * 1e9),
            'user_ns': round(usage.ru_utime * 1e9), 'system_ns': round(usage.ru_stime * 1e9),
            'minor_faults': usage.ru_minflt, 'major_faults': usage.ru_majflt,
            'voluntary_context_switches': usage.ru_nvcsw,
            'involuntary_context_switches': usage.ru_nivcsw}


for _ in range(8):
    for arm in binaries:
        measure(arm)
rng = random.Random(84531)
measurements = {'baseline_candidate': [], 'baseline_aa': [], 'candidate_aa': []}
for block in range(pairs):
    groups = [('baseline_candidate', ['baseline', 'candidate']),
              ('baseline_aa', ['baseline', 'baseline']),
              ('candidate_aa', ['candidate', 'candidate'])]
    rng.shuffle(groups)
    for name, arms in groups:
        if rng.randrange(2):
            arms.reverse()
        first, second = (measure(arm) for arm in arms)
        if name == 'baseline_candidate' and arms[0] == 'candidate':
            first, second = second, first
        measurements[name].append([first, second])
    if (block + 1) % 64 == 0:
        print(f'{case}: {block + 1}/{pairs} blocks complete', flush=True)
os.close(devnull)
summaries = {}
for group, rows in measurements.items():
    summaries[group] = {}
    for metric in rows[0][0]:
        left = [a[metric] for a, _ in rows]
        right = [b[metric] for _, b in rows]
        summary = {'first_median': statistics.median(left),
                   'second_median': statistics.median(right),
                   'paired_median_difference': statistics.median(b-a for a, b in zip(left, right))}
        if all(left):
            ratios = [b/a-1 for a, b in zip(left, right)]
            summary['paired_median_percent'] = statistics.median(ratios) * 100
            bootstrap = sorted(statistics.median(rng.choices(ratios, k=len(ratios))) * 100
                               for _ in range(5000))
            summary['paired_bootstrap_95_percent'] = [bootstrap[125], bootstrap[4874]]
        summaries[group][metric] = summary
entry = {'measured_at_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
         'cpu_affinity': cpus[0], 'pairs_per_group': pairs, 'seed': 84531,
         'method': 'Randomized blocks of A/B, baseline A/A and candidate A/A. posix_spawn + wait4 per-child usage; warm outputs and binaries; one CPU, cache off, no fork.',
         'runner_sha256': hashlib.sha256(pathlib.Path(__file__).read_bytes()).hexdigest(),
         'measurements': measurements, 'summaries': summaries}
report.setdefault('wall_confirmations', {}).setdefault(case, []).append(entry)
report_path.write_text(json.dumps(report, indent=2) + '\n')
print(json.dumps(summaries, indent=2))
