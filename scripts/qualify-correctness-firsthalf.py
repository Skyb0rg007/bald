#!/usr/bin/env python3
"""Independently bind first-half Callgrind samples to raw counters and shipping binaries."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import statistics


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--evidence', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--candidate-manifest', default='candidate6-artifacts.json')
    parser.add_argument('--baseline-manifest', default='new-baseline-artifacts.json')
    for domain in ['root', 'layout', 'archives', 'formats']:
        parser.add_argument('--' + domain, type=Path, required=True)
    args = parser.parse_args()
    evidence = args.evidence.resolve()
    manifests = {arm: json.loads((evidence / name).read_text()) for arm, name in [
        ('baseline', args.baseline_manifest), ('candidate', args.candidate_manifest)]}
    for manifest in manifests.values():
        assert manifest['profile'] == 'release' and manifest['default_features']
        assert manifest['lto'] == 'thin' and manifest['codegen_units'] == 1
        assert not any(manifest['environment'].values())
        for binary in manifest['binaries'].values():
            assert digest(Path(binary['path'])) == binary['sha256']
    assert manifests['baseline']['source_commit'] != manifests['candidate']['source_commit']
    audit = {'counter': 'Callgrind Ir; hardware instructions unavailable',
             'gate': '100 * median(candidate) < 101 * median(baseline)',
             'candidate_source': manifests['candidate']['source_commit'],
             'baseline_source': manifests['baseline']['source_commit'],
             'manifests': manifests, 'rows': []}
    expected = {'root': 36, 'layout': 64, 'archives': 44, 'formats': 16}
    seen = set()
    for domain, count in expected.items():
        directory = getattr(args, domain).resolve()
        report = json.loads((directory / 'report.json').read_text())
        assert len(report['rows']) == count, (domain, len(report['rows']), count)
        if domain == 'formats':
            for arm, manifest in manifests.items():
                assert report['manifests'][arm]['data'] == manifest
        else:
            for arm, binaries in report['binaries'].items():
                for name, sha in binaries.items():
                    assert sha == manifests[arm]['binaries'][name]['sha256']
        for row in report['rows']:
            samples = row['counts'] if domain == 'formats' else row['instructions']
            assert set(samples) == {'baseline', 'candidate'}
            raw = []
            for arm, values in samples.items():
                assert len(values) == 3 and all(value > 0 for value in values)
                for pair, value in enumerate(values):
                    if domain == 'formats':
                        path = directory / (row['frontend'] + '-' + row['case']) / f'{pair}-{arm}.callgrind'
                    else:
                        path = directory / f"{row['binary']}-{row['flavor']}-{row['case']}-{pair}-{arm}.callgrind"
                    assert path not in seen, path
                    seen.add(path)
                    actual = re.search(r'^summary: (\d+)\s*$', path.read_text(), re.M)
                    assert actual and int(actual[1]) == value, (path, value)
                    raw.append({'path': str(path.relative_to(directory)), 'sha256': digest(path), 'Ir': value})
            base, candidate = map(statistics.median, [samples['baseline'], samples['candidate']])
            passed = 100 * candidate < 101 * base
            assert passed, (domain, row['case'], base, candidate)
            audit['rows'].append({'domain': domain, 'case': row['case'],
                                  'frontend': row.get('frontend', row.get('binary')),
                                  'flavor': row.get('flavor'), 'baseline_median': base,
                                  'candidate_median': candidate, 'ratio': candidate / base,
                                  'raw_profiles': raw, 'pass': passed})
    audit['cells'] = len(audit['rows'])
    audit['raw_profiles'] = len(seen)
    audit['maximum_percent_increase'] = 100 * (max(row['ratio'] for row in audit['rows']) - 1)
    audit['pass'] = all(row['pass'] for row in audit['rows'])
    args.output.write_text(json.dumps(audit, indent=2) + '\n')
    print(json.dumps({key: audit[key] for key in ['cells', 'raw_profiles', 'maximum_percent_increase', 'pass']}))


if __name__ == '__main__':
    main()
