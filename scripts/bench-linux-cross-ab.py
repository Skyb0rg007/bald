#!/usr/bin/env python3
"""Paired before/after cross-link timings using a retained bench-linux-cross corpus.

Every sample removes the output, disables Bald's cache, drains descendants, and
checks byte identity against the other build. Generate the manifest with
bench-linux-cross.py --work-dir DIR --result MANIFEST first.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import platform
import random
import statistics
import subprocess

import bench_env
import bench_exec


def sha256(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--manifest', type=Path, required=True)
    p.add_argument('--before', type=Path, required=True)
    p.add_argument('--after', type=Path, required=True)
    p.add_argument('--result', type=Path, required=True)
    p.add_argument('--runs', type=int, default=40)
    args = p.parse_args()
    if args.runs < 2 or args.runs % 2:
        p.error('--runs must be positive, even, and at least two')
    manifest = json.loads(args.manifest.read_text())
    env = bench_env.controlled_environment()
    env['BALD_CACHE'] = '0'
    builds = {name: str(path.resolve()) for name, path in
              [('before', args.before), ('after', args.after)]}
    report = {
        'host': platform.platform(), 'load_start': os.getloadavg(),
        'affinity': sorted(os.sched_getaffinity(0)),
        'manifest_sha256': sha256(args.manifest),
        'objects': manifest['objects'], 'extra_functions': manifest.get('extra_functions', 0),
        'builds': {name: {'path': path, 'sha256': sha256(Path(path))}
                   for name, path in builds.items()},
        'source_diff_sha256': hashlib.sha256(subprocess.check_output(['git', 'diff'])).hexdigest(),
        'regime': 'warm pages, fresh output, BALD_CACHE=0, two warmups, alternating order',
        'cases': [],
    }
    for case in manifest['cases']:
        command = case['arms']['bald']['command']
        output = next((v[5:] for v in command if v.startswith('/out:')), None)
        if output is None:
            output = command[command.index('-o') + 1]
        output = Path(output)
        samples = {name: [] for name in builds}
        for index in range(args.runs + 2):
            hashes = {}
            order = ['before', 'after'] if index % 2 == 0 else ['after', 'before']
            for name in order:
                output.unlink(missing_ok=True)
                elapsed, code, drained, diagnostic = bench_exec.run(
                    [builds[name], *command[1:]], cwd=Path.cwd(), environment=env)
                if code or not drained:
                    raise RuntimeError(f'{name}: {diagnostic}')
                hashes[name] = sha256(output)
                if index >= 2:
                    samples[name].append(elapsed)
            if hashes['before'] != hashes['after']:
                raise RuntimeError(f"Output differs: {case['format']}/{case['arch']}")
        ratios = [b / a for b, a in zip(samples['before'], samples['after'])]
        rng = random.Random(0)
        bootstrap = sorted(statistics.median(rng.choices(ratios, k=len(ratios)))
                           for _ in range(5000))
        item = {
            'format': case['format'], 'arch': case['arch'], 'command': command,
            'input_sha256': case['input_sha256'], 'samples_ms': samples,
            'median_ms': {k: statistics.median(v) for k, v in samples.items()},
            'paired_speedup': statistics.median(ratios),
            'paired_speedup_95pct_bootstrap': [bootstrap[125], bootstrap[4874]],
            'identical_output': True,
        }
        report['cases'].append(item)
        print(item['format'], item['arch'], item['median_ms'],
              'paired speedup', round(item['paired_speedup'], 3),
              '95% interval', item['paired_speedup_95pct_bootstrap'], flush=True)
    report['load_end'] = os.getloadavg()
    args.result.parent.mkdir(parents=True, exist_ok=True)
    args.result.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
