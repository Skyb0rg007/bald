#!/usr/bin/env python3
"""Combine repeated `bench-incremental-windows.py` replays into one table.

Each replay starts from fresh outputs, so its links are independent
samples of the same edits. For every arm this prints the median across
replays of the fresh link, of the median simple edit (`lines`, `body`,
`helper`, `call`) and `#include` edit (`print`), and of the session total,
with the range across replays in brackets, plus Bald's patch count.

    summarize-incremental-windows.py replay-1.json replay-2.json ...
"""
import json
import statistics
import sys


def summary(report):
    steps = report['steps']
    arms = {}
    for arm in steps[0]['links']:
        def seconds(step):
            return step['links'][arm]['seconds']
        simple = [seconds(s) for s in steps[1:] if s.get('kind') != 'print']
        include = [seconds(s) for s in steps[1:] if s.get('kind') == 'print']
        patched = sum('patched' in (s['links'][arm].get('outcome') or '') for s in steps[1:])
        failed = sum(bool(s['links'][arm].get('exit_code') or s['links'][arm].get('validation_failure'))
                     for s in steps)
        arms[arm] = {
            'fresh': seconds(steps[0]),
            'simple': statistics.median(simple) if simple else None,
            'include': statistics.median(include) if include else None,
            'total': sum(seconds(s) for s in steps),
            'patched': patched,
            'edits': len(steps) - 1,
            'failed': failed,
        }
    return arms


def cell(values):
    values = [v for v in values if v is not None]
    if not values:
        return ''
    return f'{statistics.median(values):.2f} s [{min(values):.2f}, {max(values):.2f}]'


def main():
    reports = [json.load(open(path, encoding='utf-8')) for path in sys.argv[1:]]
    if not reports:
        sys.exit(__doc__)
    summaries = [summary(report) for report in reports]
    shas = {report['bald']['sha256'] for report in reports}
    print(f'{len(reports)} replays, Bald sha256 {", ".join(sorted(shas))}')
    print('| Arm | Fresh link | Simple edit | `#include` edit | All links | Patched | Failed |')
    print('|---|---:|---:|---:|---:|---:|---:|')
    for arm in summaries[0]:
        rows = [s[arm] for s in summaries if arm in s]
        patched = f'{sum(r["patched"] for r in rows)}/{sum(r["edits"] for r in rows)}' if arm.startswith('bald') else ''
        print(f'| {arm} | {cell(r["fresh"] for r in rows)} | {cell(r["simple"] for r in rows)} | '
              f'{cell(r["include"] for r in rows)} | {cell(r["total"] for r in rows)} | {patched} | '
              f'{sum(r["failed"] for r in rows)} |')


if __name__ == '__main__':
    main()
