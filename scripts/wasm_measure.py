"""Shared isolated-link measurement. Compilation and runtime checks belong to callers."""
import csv
import hashlib
import math
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

import bench_exec
import bench_stats


def measure(commands, output, samples, env, rss_samples=0, prepare=None,
            order_key=None, direct_exec=False):
    if samples < 1 or rss_samples < 0:
        raise ValueError('samples must be positive and RSS samples nonnegative')
    def launch(command):
        if direct_exec:
            wall, status, drained, error = bench_exec.run(command, cwd=Path.cwd(), environment=env)
            if status or not drained:
                raise RuntimeError(f'link failed or descendants did not drain: {error}')
            return wall / 1000
        started = time.perf_counter()
        subprocess.run(command, check=True, env=env, timeout=120)
        return time.perf_counter() - started

    output = Path(output)
    results = {name: {'instructions': [], 'counter_running_percent': [],
                      'total_instructions': [], 'total_counter_running_percent': [],
                      'elapsed_seconds': []} for name in commands}
    with tempfile.TemporaryDirectory(prefix='bald-link-measure-') as tmp:
        counters = Path(tmp)/'counters.csv'
        for metric in ('instructions', 'elapsed_seconds', 'max_rss_kib'):
            count = rss_samples if metric == 'max_rss_kib' else samples
            orders = (bench_stats.balanced_arm_orders(list(commands), count, f'{order_key}:{metric}')
                      if order_key is not None and count else None)
            for sample in range(count):
                order = list(orders[sample]) if orders else list(commands)
                if orders is None and sample % 2:
                    order.reverse()
                for name in order:
                    if prepare is not None:
                        prepare(name, metric, sample)
                    output.unlink(missing_ok=True)
                    command = commands[name]
                    if order_key is not None:
                        results[name].setdefault('sample_orders', {}).setdefault(metric, []).append(order)
                    if metric == 'instructions':
                        launch(['perf', 'stat', '--no-big-num', '-x', ',', '-o', str(counters),
                                        '-e', 'instructions:u,instructions', '--', *command])
                        events = {row[2]: row for row in csv.reader(counters.read_text().splitlines())
                                  if len(row) > 4}
                        for event_name, field, running in (
                                ('instructions:u', 'instructions', 'counter_running_percent'),
                                ('instructions', 'total_instructions', 'total_counter_running_percent')):
                            event = events[event_name]
                            results[name][field].append(int(event[0]))
                            results[name][running].append(float(event[4]))
                    elif metric == 'elapsed_seconds':
                        results[name][metric].append(launch(command))
                    else:
                        launch(['/usr/bin/time', '-f', '%M %U %S' if direct_exec else '%M',
                                '-o', str(counters), *command])
                        fields = counters.read_text().split()
                        results[name].setdefault(metric, []).append(int(fields[0]))
                        if direct_exec:
                            results[name].setdefault('cpu_seconds', []).append(float(fields[1]) + float(fields[2]))
                    digest = hashlib.sha256(output.read_bytes()).hexdigest()
                    previous = results[name].setdefault('output_sha256', digest)
                    if digest != previous:
                        raise RuntimeError(f'{name}: nondeterministic output across samples')
                    results[name]['output_bytes'] = output.stat().st_size
    for result in results.values():
        for metric in ('instructions', 'total_instructions', 'elapsed_seconds', 'max_rss_kib', 'cpu_seconds'):
            if metric in result:
                result['median_'+metric] = statistics.median(result[metric])
    return results


def regressions(before, after, instruction_ratio=1.03, size_ratio=1.0):
    """Guard total CPU work, retaining the user-only rule for historical records.

    Kernel I/O is real linker work: moving zero detection out of write(2) must
    not look like a work regression when total instructions decrease. Never mix
    the old user-only measurements with the new inclusive measurements.
    """
    failures = []
    if before.keys() != after.keys():
        return ['case sets differ; missing cases must not silently pass']
    for name in before:
        old, new = before[name], after[name]
        inclusive = 'median_total_instructions' in old
        if inclusive != ('median_total_instructions' in new):
            failures.append(f'{name}: instruction event sets differ')
            continue
        fields = ['counter_running_percent']
        if inclusive:
            fields.append('total_counter_running_percent')
        for field in fields:
            counters = old.get(field, []) + new.get(field, [])
            if not old.get(field) or not new.get(field) or any(not math.isfinite(x) or x < 99 for x in counters):
                failures.append(f'{name}: {field} counters were multiplexed or incomplete')
        instruction_key = 'median_total_instructions' if inclusive else 'median_instructions'
        for key, limit in [(instruction_key, instruction_ratio), ('output_bytes', size_ratio)]:
            if new[key] > old[key] * limit:
                failures.append(f'{name}: {key} {old[key]} -> {new[key]} exceeds ratio {limit}')
    return failures
