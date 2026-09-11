"""Shared isolated-link measurement. Compilation and runtime checks belong to callers."""
import csv
import hashlib
import math
from pathlib import Path
import statistics
import subprocess
import tempfile
import time


def measure(commands, output, samples, env, rss_samples=0, prepare=None):
    if samples < 1 or rss_samples < 0:
        raise ValueError('samples must be positive and RSS samples nonnegative')
    output = Path(output)
    results = {name: {'instructions': [], 'counter_running_percent': [],
                      'elapsed_seconds': []} for name in commands}
    with tempfile.TemporaryDirectory(prefix='bald-link-measure-') as tmp:
        counters = Path(tmp)/'counters.csv'
        for metric in ('instructions', 'elapsed_seconds', 'max_rss_kib'):
            for sample in range(rss_samples if metric == 'max_rss_kib' else samples):
                order = list(commands)
                if sample % 2:
                    order.reverse()
                for name in order:
                    if prepare is not None:
                        prepare(name, metric, sample)
                    output.unlink(missing_ok=True)
                    command = commands[name]
                    if metric == 'instructions':
                        subprocess.run(['perf', 'stat', '--no-big-num', '-x', ',', '-o', str(counters),
                                        '-e', 'instructions:u', '--', *command], check=True, env=env)
                        event = next(row for row in csv.reader(counters.read_text().splitlines())
                                     if len(row) > 4 and row[2] == 'instructions:u')
                        results[name][metric].append(int(event[0]))
                        results[name]['counter_running_percent'].append(float(event[4]))
                    elif metric == 'elapsed_seconds':
                        start = time.perf_counter()
                        subprocess.run(command, check=True, env=env)
                        results[name][metric].append(time.perf_counter()-start)
                    else:
                        subprocess.run(['/usr/bin/time', '-f', '%M', '-o', str(counters),
                                        *command], check=True, env=env)
                        results[name].setdefault(metric, []).append(int(counters.read_text()))
                    digest = hashlib.sha256(output.read_bytes()).hexdigest()
                    previous = results[name].setdefault('output_sha256', digest)
                    if digest != previous:
                        raise RuntimeError(f'{name}: nondeterministic output across samples')
                    results[name]['output_bytes'] = output.stat().st_size
    for result in results.values():
        for metric in ('instructions', 'elapsed_seconds', 'max_rss_kib'):
            if metric in result:
                result['median_'+metric] = statistics.median(result[metric])
    return results


def regressions(before, after, instruction_ratio=1.03, size_ratio=1.0):
    """No wall-time gate: machine noise must not turn into a brittle CI failure."""
    failures = []
    if before.keys() != after.keys():
        return ['case sets differ; missing cases must not silently pass']
    for name in before:
        old, new = before[name], after[name]
        counters = old['counter_running_percent'] + new['counter_running_percent']
        if not old['counter_running_percent'] or not new['counter_running_percent'] or any(not math.isfinite(x) or x < 99 for x in counters):
            failures.append(f'{name}: instruction counters were multiplexed or incomplete')
        for key, limit in [('median_instructions', instruction_ratio), ('output_bytes', size_ratio)]:
            if new[key] > old[key] * limit:
                failures.append(f'{name}: {key} {old[key]} -> {new[key]} exceeds ratio {limit}')
    return failures
