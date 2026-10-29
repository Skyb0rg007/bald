#!/usr/bin/env python3
"""Build the complete frozen audit plan from archived oldest-ten evidence."""
import argparse
import hashlib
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
    manifests = {arm: root / name for arm, name in [('baseline', 'baseline-artifacts.json'),
                                                    ('candidate', label + '-artifacts.json')]}
    metadata = {arm: json.loads(path.read_text()) for arm, path in manifests.items()}
    frozen = json.loads((root / 'performance-plan.json').read_text())
    entries = []
    seen_reports, seen_raw = set(), set()

    def digest(path):
        with path.open('rb') as stream:
            return hashlib.file_digest(stream, 'sha256').hexdigest()

    def add(partition, report, archive, prefix):
        data = json.loads(report.read_text())
        assert data['counter'] == 'instructions:u'
        assert data['cpu'] == frozen['partitions'][partition]['cpu']
        assert report.resolve() not in seen_reports, report
        seen_reports.add(report.resolve())
        raw_key = (archive.resolve(), prefix.rstrip('/') + '/')
        assert not any(path == raw_key[0] and (raw_key[1].startswith(other) or other.startswith(raw_key[1]))
                       for path, other in seen_raw), raw_key
        seen_raw.add(raw_key)
        with tarfile.open(archive, 'r:gz') as stream:
            raw_report = stream.extractfile(raw_key[1] + 'report.json')
            assert raw_report is not None and raw_report.read() == report.read_bytes(), report
        if 'manifests' in data:
            for arm in ['baseline', 'candidate']:
                receipt = data['manifests'][arm]
                assert receipt['sha256'] == digest(manifests[arm]), report
                assert receipt['data'] == metadata[arm], report
        else:
            assert 'artifacts' in data, report
            for arm in ['baseline', 'candidate']:
                receipt = data['artifacts'][arm]
                matches = [entry for entry in metadata[arm]['binaries'].values()
                           if entry['sha256'] == receipt['sha256']]
                assert len(matches) == 1, (report, arm)
                assert Path(receipt['path']).resolve() == Path(matches[0]['path']).resolve(), report
                assert digest(Path(receipt['path'])) == receipt['sha256'], report
        rows = data['rows']
        cells = len(rows) if not rows or 'samples' in rows[0] else len({row['case'] for row in rows})
        entries.append({'partition': partition, 'path': str(report), 'cpu': data['cpu'],
                        'cells': cells, 'raw_archive': str(archive), 'raw_prefix': prefix.rstrip('/') + '/'})

    for partition in ['root', 'prior_scripts', 'formats', 'incoming_named_merge', 'pe_icf']:
        directory = root / {'root': 'root', 'prior_scripts': 'prior-scripts', 'formats': 'formats',
                            'incoming_named_merge': 'incoming-named-merge', 'pe_icf': 'pe-icf'}[partition] / label
        summary = json.loads((directory / 'summary.json').read_text())
        bound_source = (summary['manifests']['candidate']['data']['source_commit']
                        if 'manifests' in summary else summary['source_commit'])
        assert bound_source == manifest['source_commit']
        leaves = directory / 'raw-leaves.json'
        if leaves.exists():
            for entry in json.loads(leaves.read_text())['reports']:
                add(partition, Path(entry['path']), Path(entry['raw_archive']), entry['raw_prefix'])
            continue
        archive = directory / 'raw.tar.gz'
        with tarfile.open(archive, 'r:gz') as stream:
            reports = [member.name for member in stream.getmembers()
                       if member.isfile() and member.name.endswith('/report.json')
                       and 'counter' in json.loads(stream.extractfile(member).read())]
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
        pe = root / 'pe'
        add('pe', pe / f'{label}-{frontend}-performance-report.json',
            pe / f'{label}-{frontend}-performance.tar.gz', f'bald-oldest10-pe-{label}-{frontend}-performance')
    totals = {name: sum(entry['cells'] for entry in entries if entry['partition'] == name)
              for name in frozen['partitions']}
    assert totals == {name: row['cells'] for name, row in frozen['partitions'].items()}, totals
    assert sum(totals.values()) == frozen['expected_cells'] == 408
    plan = {'source_commit': manifest['source_commit'], 'expected_cells': frozen['expected_cells'],
            'partitions': totals, 'reports': entries}
    path = args.output / 'counter-plan.json'
    path.write_text(json.dumps(plan, indent=2) + '\n')
    return subprocess.call([sys.executable, str(Path(__file__).with_name('qualify-correctness-oldest20-summary.py')),
                            '--plan', str(path), '--output', str(args.output / 'counter-audit.json'),
                            '--require-unmultiplexed'])


if __name__ == '__main__':
    raise SystemExit(main())
