#!/usr/bin/env python3
"""Preserve passing and failing incoming named-merge guards without filtering rows."""
import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tarfile


def sha(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def write(path, data):
    path.write_text(json.dumps(data, indent=2) + '\n')


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shipping', required=True, type=int)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent / 'results/correctness-oldest10-2026-10-29'
    source = Path(f'/tmp/bald-oldest10-incoming-named-merge-shipping{args.shipping}')
    output = root / 'incoming-named-merge' / ('shipping' + str(args.shipping))
    assert not output.exists(), 'preserve previous evidence'
    output.mkdir(parents=True)
    original = json.loads((source / 'qualification.json').read_text())
    archive = output / 'raw.tar.gz'
    reports, observations, cells = [], [], []
    with tarfile.open(archive, 'w:gz') as raw:
        raw.add(source, arcname=source.name)
        for path in sorted(Path('/tmp').glob(f'bald-oldest10-named-merge-profile{args.shipping}-*')):
            raw.add(path, arcname='profiles/' + path.name)
    for frontend in ['native', 'universal']:
        report = source / frontend / 'report.json'
        data = json.loads(report.read_text())
        assert data['cpu'] == 28 and data['pairs'] == 15 and data['counter'] == 'instructions:u'
        assert len(data['rows']) == 2
        destination = output / (frontend + '-report.json')
        shutil.copyfile(report, destination)
        reports.append({'path': str(destination.resolve()), 'raw_archive': str(archive.resolve()),
                        'raw_prefix': source.name + '/' + frontend})
        for row in data['rows']:
            assert row['baseline_matches_oracle']
            assert row['arm_facts']['baseline'] == row['arm_facts']['candidate'] == row['reference_facts']
            medians = {arm: sorted(row['samples'][arm])[7] for arm in ['baseline', 'candidate']}
            passed = 100 * medians['candidate'] < 101 * medians['baseline']
            assert row['pass'] == passed
            cells.append({'frontend': frontend, 'case': row['case'], 'medians': medians,
                          'percent_change': 100 * (medians['candidate'] / medians['baseline'] - 1), 'pass': passed})
            count = row['case'].split('-')[-1]
            for arm in ['baseline', 'candidate']:
                assert len(row['samples'][arm]) == 15
                for pair, expected in enumerate(row['samples'][arm]):
                    path = source / frontend / count / f'{pair}-{arm}.perf'
                    lines = [line for line in path.read_text().splitlines() if line and not line.startswith('#')]
                    assert len(lines) == 1
                    fields = lines[0].split(',')
                    assert int(fields[0]) == expected > 0 and fields[2] == 'instructions:u' and fields[4] == '100.00'
                    observations.append({'frontend': frontend, 'case': row['case'], 'pair': pair, 'arm': arm,
                                         'count': expected, 'sha256': sha(path), 'running_percent': fields[4]})
    assert len(cells) == 4 and len(observations) == 120
    summary = {**original, 'status': 'passed' if all(row['pass'] for row in cells) else 'failed',
               'independent_cells': cells, 'positive_observations': 120, 'all_unmultiplexed': True,
               'raw_archive': {'path': archive.name, 'sha256': sha(archive), 'bytes': archive.stat().st_size}}
    write(output / 'summary.json', summary)
    write(output / 'raw-leaves.json', {'reports': reports})
    write(output / 'counter-observations.json', observations)
    print(args.shipping, 'incoming named-merge:', summary['status'], '4 cells, 120 audited counters')


if __name__ == '__main__':
    main()
