#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Replay captured application final links against identical immutable inputs.

Uses a report from bench-wasm-partial-size.py, including its retained scratch
inputs. Partial links and compiler drivers are excluded from measurements.
"""
import argparse
import json
import os
from pathlib import Path
import platform
import subprocess

# Bald's links here leave no slack for relinks, as before the incremental
# layout became the default: the other linkers' links have none.
os.environ.setdefault("BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL", "0")

from script_support import load_script

bench = load_script('bench-wasm-partial-size.py', 'partial_bench')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--capture-report', type=Path, required=True)
    parser.add_argument('--before', type=Path, required=True)
    parser.add_argument('--linker', type=Path, required=True)
    parser.add_argument('--directory', type=Path, required=True)
    parser.add_argument('--samples', type=int, default=51)
    parser.add_argument('--counters', type=int, default=9)
    parser.add_argument('--rss-samples', type=int, default=7)
    args = parser.parse_args()
    if min(args.samples, args.counters, args.rss_samples) < 1:
        parser.error('sample counts must be positive')
    source = json.loads(args.capture_report.read_text())
    args.directory = args.directory.resolve()
    args.directory.mkdir()  # Do not overwrite a previous measurement.
    before, linker = args.before.resolve(), args.linker.resolve()
    hashes = {str(path): bench.digest(path) for path in (before, linker)}
    env = os.environ.copy()
    report = {
        'scope': 'identical captured final-link inputs; warm filesystem; fresh outputs; '
                 'randomized A/B/A control; compilation and partial linking excluded',
        'capture_report': str(args.capture_report.resolve()),
        'capture_report_sha256': bench.digest(args.capture_report),
        'binary_sha256': hashes,
        'samples': args.samples, 'counter_samples': args.counters,
        'rss_samples': args.rss_samples, 'warmups': 3,
        'cpu_affinity': sorted(os.sched_getaffinity(0)),
        'uname': list(platform.uname()),
        'thread_environment': {key: env.get(key) for key in
                               ('RAYON_NUM_THREADS', 'BALD_THREADS')},
        'cases': [],
    }
    for case in source['cases']:
        directory = args.directory / case['case']
        directory.mkdir()
        command = case['commands']['after']['final'][1:].copy()
        command[command.index('-o') + 1] = '{output}'
        inputs = {arg: bench.digest(arg) for arg in command
                  if not arg.startswith('-') and Path(arg).is_file()}
        stages = {'final': {'arguments': command}}
        inputs.update(bench.library_snapshot(stages))
        result = bench.measure(stages, linker, directory, env,
                               args.samples, args.counters, before)
        for policy in ('before', 'after'):
            rss = []
            command = result['commands'][policy]['final']
            output = Path(command[command.index('-o') + 1])
            for _ in range(args.rss_samples):
                output.unlink(missing_ok=True)
                stats = directory / 'rss.txt'
                subprocess.run(['/usr/bin/time', '-f', '%M', '-o', str(stats),
                                *command], env=env, check=True, stdout=subprocess.DEVNULL)
                rss.append(int(stats.read_text().strip()))
                if bench.digest(output) != result['results'][policy]['final']['output_sha256']:
                    raise RuntimeError('RSS run changed output bytes')
            result['results'][policy]['final']['peak_rss_kib'] = rss
        for path, sha in {**inputs, **hashes}.items():
            if bench.digest(path) != sha:
                raise RuntimeError(f'input or binary changed during measurement: {path}')
        report['cases'].append({'case': case['case'], 'input_sha256': inputs, **result})
        print(case['case'], result['ratios_over_before']['after']['final'], flush=True)
    report['status'] = 'passed'
    (args.directory / 'results.json').write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
