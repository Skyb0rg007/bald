#!/usr/bin/env python3
"""Archive full ELF qualification while keeping leaf reports directly reviewable."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import shutil
import tarfile


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['correctness', 'performance', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    assert not output.exists(), 'preserve previous evidence'
    output.mkdir(parents=True)
    reports, refs, leafs = {}, {}, []
    for phase in ['correctness', 'performance']:
        source = getattr(args, phase).resolve()
        report = json.loads((source / 'qualification.json').read_text())
        reports[phase] = report
        destination = output / (phase + '.json')
        shutil.copyfile(source / 'qualification.json', destination)
        archive = output / (phase + '-raw.tar.gz')
        with tarfile.open(archive, 'w:gz') as stream:
            stream.add(source, arcname=source.name)
        refs[phase] = {'path': destination.name, 'sha256': digest(destination),
                       'raw_archive': archive.name, 'raw_archive_sha256': digest(archive),
                       'raw_original_path': str(source)}
        if phase == 'performance':
            for run in report['runs']:
                name = run['suite'] + '-' + run['frontend']
                leaf = output / (name + '-report.json')
                shutil.copyfile(source / name / 'report.json', leaf)
                leafs.append({'suite': run['suite'], 'frontend': run['frontend'],
                              'path': leaf.name, 'sha256': digest(leaf),
                              'raw_member': source.name + '/' + name,
                              'raw_archive': archive.name})
    for arm in ['baseline', 'candidate']:
        assert reports['correctness']['manifests'][arm] == reports['performance']['manifests'][arm]
    audit = []
    for leaf in leafs:
        data = json.loads((output / leaf['path']).read_text())
        for row in data['rows']:
            samples = row['samples']
            medians = {arm: sorted(samples[arm])[7] for arm in ['baseline', 'candidate']}
            assert all(len(samples[arm]) == 15 and all(count > 0 for count in samples[arm]) for arm in samples)
            audit.append({'suite': leaf['suite'], 'frontend': leaf['frontend'],
                          'case': row['case'], 'flavor': row['flavor'], 'medians': medians,
                          'percent_change': row['percent_change'],
                          'strict_1_percent_pass': medians['candidate'] * 100 < medians['baseline'] * 101})
    (output / 'instruction-audit.json').write_text(json.dumps(audit, indent=2) + '\n')
    routes = []
    for source in args.correctness.glob('*-routes.jsonl'):
        routes.extend(json.loads(line) for line in source.read_text().splitlines())
    summary = {'status': 'passed' if all(r['status'] == 'passed' for r in reports.values())
               and all(row['strict_1_percent_pass'] for row in audit) else 'failed',
               'source_commit': reports['correctness']['manifests']['candidate']['data']['source_commit'],
               'scope': ['F1307', 'F1308', 'F1309', 'F1310'],
               'correctness_methods': reports['correctness']['total_methods'],
               'primary_methods_per_frontend': 9, 'performance_cells': len(audit),
               'observations': len(audit) * 30, 'pairs': 15,
               'maximum_percent_change': max(row['percent_change'] for row in audit),
               'completion_routes': {'total': len(routes),
                   'null': sum('cache: null link' in entry['stderr'] for entry in routes),
                   'retained': sum('applied retained' in entry['stderr'] for entry in routes)},
               'artifact_manifests': {arm: {'path': os.path.relpath(Path(reports['correctness']['manifests'][arm]['path']).resolve(), output),
                                           'sha256': reports['correctness']['manifests'][arm]['sha256']}
                                      for arm in ['baseline', 'candidate']},
               'reports': refs, 'performance_leafs': leafs,
               'instruction_audit': {'path': 'instruction-audit.json', 'sha256': digest(output / 'instruction-audit.json')}}
    for name, sha in reports['correctness']['harnesses'].items() | reports['performance']['harnesses'].items():
        source = Path(__file__).resolve().parent / name
        assert digest(source) == sha, (name, 'harness drift')
        (output / (name + '.gz')).write_bytes(gzip.compress(source.read_bytes(), mtime=0))
    assert summary['correctness_methods'] == 114
    assert summary['performance_cells'] == 142
    (output / 'qualification.json').write_text(json.dumps(summary, indent=2) + '\n')
    print(json.dumps(summary, indent=2))


if __name__ == '__main__':
    main()
