#!/usr/bin/env python3
"""Independently recompute every oldest20 gate from retained paired counts."""
import argparse
from collections import Counter, defaultdict
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import re
import statistics
import tarfile


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--plan', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--require-unmultiplexed', action='store_true')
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
        expected = {arm: Counter(n for row in rows for n in row['samples'][arm])
                    for arm in ['baseline', 'candidate']}
        observed = {arm: Counter() for arm in expected}
        raw_hashes = {}
        def inspect(name, payload):
            if not name.endswith('.perf') or 'seed' in Path(name).name:
                return
            arm = next((arm for arm in expected if re.search(r'(?:^|-)' + arm + r'\.perf$', name)), None)
            assert arm is not None, name
            count = int(re.search(rb'^(\d+)[;,][^\n]*instructions:u', payload, re.M)[1])
            assert count > 0, name
            if args.require_unmultiplexed:
                line = next(line for line in payload.decode().splitlines()
                            if 'instructions:u' in line and not line.startswith('#'))
                fields = re.split('[;,]', line)
                assert fields[2].strip() == 'instructions:u', name
                assert Decimal(fields[4].strip().rstrip('%')) == 100, (name, fields)
            observed[arm][count] += 1
            assert name not in raw_hashes, ('duplicate raw counter name', name)
            raw_hashes[name] = hashlib.sha256(payload).hexdigest()
        if 'raw_archive' in entry:
            archive_path = Path(entry['raw_archive'])
            with tarfile.open(archive_path, 'r:gz') as archive:
                for member in archive.getmembers():
                    if member.isfile() and member.name.startswith(entry['raw_prefix']) and member.name.endswith('.perf'):
                        inspect(member.name, archive.extractfile(member).read())
            raw_source = {'archive': str(archive_path), 'sha256': digest(archive_path)}
        else:
            directory = Path(entry.get('raw_directory', path.parent))
            for raw in directory.rglob('*.perf'):
                inspect(str(raw.relative_to(directory)), raw.read_bytes())
            raw_source = {'directory': str(directory)}
        assert observed == expected, (path, 'raw counters differ from report samples')
        reports.append({**entry, 'sha256': digest(path), 'raw_source': raw_source,
                        'raw_counter_files': raw_hashes})
    assert len(cells) == plan['expected_cells'] and len(cells) > 0, len(cells)
    result = {'source_commit': plan['source_commit'], 'pairs_per_cell': 15,
              'counter': 'instructions:u', 'strict_limit_percent': 1,
              'unmultiplexed_required': args.require_unmultiplexed,
              'plan_sha256': digest(args.plan), 'reports': reports,
              'cells': len(cells), 'passing_cells': sum(row['pass'] for row in cells),
              'maximum_change_percent': max(row['percent_change'] for row in cells),
              'pass': all(row['pass'] for row in cells), 'rows': cells}
    args.output.write_text(json.dumps(result, indent=2) + '\n')
    print(json.dumps({k: v for k, v in result.items() if k not in ['reports', 'rows']}))
    return 0 if result['pass'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
