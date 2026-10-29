#!/usr/bin/env python3
"""Add fifteen matched wall-time observations to the format instruction proof."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import random
import statistics
import subprocess
import time
from bench_env import controlled_environment


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--instructions', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=21)
    parser.add_argument('--pairs', type=int, default=15)
    parser.add_argument('--batch', type=int, default=25)
    parser.add_argument('--cases', help='Comma-separated frontend-case names; default all cells')
    args = parser.parse_args()
    assert not args.output.exists(), 'preserve earlier measurements'
    root = args.instructions.resolve().parent
    instruction_report = json.loads(args.instructions.read_text())
    assert instruction_report['status'] == 'passed'
    os.sched_setaffinity(0, {args.cpu})
    env = controlled_environment()
    env['BALD_CACHE'] = 'off'
    for manifest in instruction_report['manifests'].values():
        assert digest(manifest['path']) == manifest['sha256']
        for name, item in manifest['data']['binaries'].items():
            path = Path(item['path'])
            assert digest(path) == item['sha256'], name
    report = {'status': 'running', 'cpu': args.cpu, 'pairs': args.pairs, 'links_per_observation': args.batch,
              'instruction_report_sha256': digest(args.instructions),
              'harness_sha256': digest(__file__),
              'gate': 'Strict 1% gate applies to matched Callgrind Ir. Wall time is supplementary.',
              'rows': []}
    rng = random.Random(1302130313051306)
    selected = set(args.cases.split(',')) if args.cases else None
    cells = [cell for cell in instruction_report['rows']
             if selected is None or cell['frontend'] + '-' + cell['case'] in selected]
    assert selected is None or {cell['frontend'] + '-' + cell['case'] for cell in cells} == selected
    for cell in cells:
        wall = {arm: [] for arm in ['baseline', 'candidate']}
        for pair in range(args.pairs):
            order = list(wall)
            rng.shuffle(order)
            for arm in order:
                start = time.perf_counter_ns()
                for _ in range(args.batch):
                    result = subprocess.run(cell['commands'][arm], cwd=root, env=env,
                                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=120)
                    assert result.returncode == 0, result.stderr.decode(errors='replace')
                elapsed = time.perf_counter_ns() - start
                wall[arm].append(elapsed)
        medians = {arm: statistics.median(values) for arm, values in wall.items()}
        report['rows'].append({'frontend': cell['frontend'], 'case': cell['case'],
                               'wall_ns': wall, 'medians_ns': medians,
                               'percent_change': 100 * (medians['candidate'] / medians['baseline'] - 1)})
        args.output.write_text(json.dumps(report, indent=2) + '\n')
    for manifest in instruction_report['manifests'].values():
        for item in manifest['data']['binaries'].values():
            assert digest(item['path']) == item['sha256']
    assert digest(__file__) == report['harness_sha256']
    report['status'] = 'passed'
    args.output.write_text(json.dumps(report, indent=2) + '\n')


if __name__ == '__main__':
    main()
