#!/usr/bin/env python3
"""Build the unchanged 398-cell audit plan from archived oldest-ten evidence."""
import argparse
import json
from pathlib import Path
import subprocess
import sys
import tarfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--shipping', type=int, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    root = Path(__file__).resolve().parent / 'results/correctness-oldest10-2026-10-29'
    label = 'shipping' + str(args.shipping)
    assert not args.output.exists(), 'preserve rejected audits'
    args.output.mkdir(parents=True)
    manifest = json.loads((root / (label + '-artifacts.json')).read_text())
    frozen = json.loads((root / 'performance-plan.json').read_text())
    entries = []

    def add(partition, report, archive, prefix):
        data = json.loads(report.read_text())
        assert data['counter'] == 'instructions:u'
        assert data['cpu'] == frozen['partitions'][partition]['cpu']
        rows = data['rows']
        cells = len(rows) if not rows or 'samples' in rows[0] else len({row['case'] for row in rows})
        entries.append({'partition': partition, 'path': str(report), 'cpu': data['cpu'],
                        'cells': cells, 'raw_archive': str(archive), 'raw_prefix': prefix.rstrip('/') + '/'})

    for partition in ['root', 'prior_scripts']:
        directory = root / ('root' if partition == 'root' else 'prior-scripts') / label
        summary = json.loads((directory / 'summary.json').read_text())
        assert summary['manifests']['candidate']['data']['source_commit'] == manifest['source_commit']
        archive = directory / 'raw.tar.gz'
        with tarfile.open(archive, 'r:gz') as stream:
            reports = [member.name for member in stream.getmembers()
                       if member.isfile() and member.name.endswith('/report.json')]
        for member in reports:
            report = directory / member
            data = json.loads(report.read_text())
            if 'counter' in data and 'rows' in data:
                add(partition, report, archive, str(Path(member).parent))
    elf = root / 'elf' / label
    qualification = json.loads((elf / 'qualification.json').read_text())
    assert qualification['source_commit'] == manifest['source_commit']
    for leaf in qualification['performance_leafs']:
        add('elf', elf / leaf['path'], elf / leaf['raw_archive'], leaf['raw_member'])
    for frontend in ['native', 'universal']:
        formats = root / 'formats'
        add('formats', formats / f'{label}-{frontend}-report.json',
            formats / (label + '-raw.tar.gz'), f'bald-oldest10-formats-{label}/performance-{frontend}')
        pe = root / 'pe'
        add('pe', pe / f'{label}-{frontend}-performance-report.json',
            pe / f'{label}-{frontend}-performance.tar.gz', f'bald-oldest10-pe-{label}-{frontend}-performance')
    totals = {name: sum(entry['cells'] for entry in entries if entry['partition'] == name)
              for name in frozen['partitions']}
    assert totals == {name: row['cells'] for name, row in frozen['partitions'].items()}, totals
    assert sum(totals.values()) == frozen['expected_cells'] == 398
    plan = {'source_commit': manifest['source_commit'], 'expected_cells': 398,
            'partitions': totals, 'reports': entries}
    path = args.output / 'counter-plan.json'
    path.write_text(json.dumps(plan, indent=2) + '\n')
    return subprocess.call([sys.executable, str(Path(__file__).with_name('qualify-correctness-oldest20-summary.py')),
                            '--plan', str(path), '--output', str(args.output / 'counter-audit.json')])


if __name__ == '__main__':
    raise SystemExit(main())
