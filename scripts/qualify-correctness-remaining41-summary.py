#!/usr/bin/env python3
"""Independently recompute every remaining41 gate from retained paired counts."""
import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import statistics


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    assert not args.output.exists(), 'preserve earlier qualification attempts'
    plan = json.loads(args.plan.read_text())
    cells = []
    reports = []
    for entry in plan['reports']:
        path = Path(entry['path'])
        data = json.loads(path.read_text())
        assert data['cpu'] == entry['cpu'], path
        assert data['counter'] == 'instructions:u', path
        rows = data['rows']
        if rows and 'samples' not in rows[0]:
            grouped = defaultdict(lambda: {'baseline': [], 'candidate': []})
            pairs = defaultdict(set)
            for row in rows:
                key = (row['case'], row['arm'])
                assert row['pair'] not in pairs[key], (path, key)
                pairs[key].add(row['pair'])
                grouped[row['case']][row['arm']].append(row['instructions'])
            assert all(pair == set(range(15)) for pair in pairs.values()), path
            rows = [{'case': case, 'samples': samples,
                     'percent_change': data['summary'][case]['change_percent']}
                    for case, samples in grouped.items()]
        assert len(rows) == entry['cells'], (path, len(rows), entry['cells'])
        for row in rows:
            samples = row['samples']
            assert set(samples) == {'baseline', 'candidate'}, path
            assert all(len(values) == 15 and all(type(n) is int and n > 0 for n in values)
                       for values in samples.values()), path
            medians = {arm: statistics.median(values) for arm, values in samples.items()}
            change = 100 * (medians['candidate'] / medians['baseline'] - 1)
            assert abs(change - row['percent_change']) < 1e-9, (path, row)
            cells.append({'partition': entry['partition'], 'report': str(path),
                          'case': row.get('case', row.get('mode')),
                          'flavor': row.get('flavor', row.get('mode')),
                          'arch': row.get('arch'), 'medians': medians,
                          'percent_change': change,
                          'pass': 100 * medians['candidate'] < 101 * medians['baseline']})
        reports.append({**entry, 'sha256': digest(path)})
    assert len(cells) == plan['expected_cells'] == 290, len(cells)
    result = {'source_commit': plan['source_commit'], 'pairs_per_cell': 15,
              'counter': 'instructions:u', 'strict_limit_percent': 1,
              'plan_sha256': digest(args.plan), 'reports': reports,
              'cells': len(cells), 'passing_cells': sum(row['pass'] for row in cells),
              'maximum_change_percent': max(row['percent_change'] for row in cells),
              'pass': all(row['pass'] for row in cells), 'rows': cells}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k not in ['reports', 'rows']}))
    return 0 if result['pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
