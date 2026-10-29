#!/usr/bin/env python3
"""Bind all-five artifacts to the four frozen incoming named-merge controls."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=28)
    args = parser.parse_args()
    root = args.output.resolve()
    assert not root.exists(), 'preserve previous evidence'
    root.mkdir(parents=True)
    manifests = {}
    for arm in ['baseline', 'candidate']:
        path = getattr(args, arm + '_manifest').resolve()
        data = json.loads(path.read_text())
        manifests[arm] = {'path': str(path), 'sha256': digest(path), 'data': data}
        for binary, info in data['binaries'].items():
            assert digest(getattr(args, arm).resolve() / binary) == info['sha256']
    scripts = Path(__file__).resolve().parent
    report = {'source_commit': manifests['candidate']['data']['source_commit'],
              'scope': 'incoming F759 matched-work performance supplement',
              'counter': 'instructions:u', 'cpu': args.cpu, 'pairs': 15, 'cells': 4,
              'manifests': manifests, 'runs': [], 'status': 'running',
              'harnesses': {name: digest(scripts / name) for name in [Path(__file__).name,
                  'bench-correctness-oldest10-named-merge.py', 'bench_env.py', 'correctness_elf_support.py']}}
    for frontend, binary in [('native', 'bald-elf'), ('universal', 'bald')]:
        command = [sys.executable, str(scripts / 'bench-correctness-oldest10-named-merge.py'),
                   '--baseline', str(args.baseline.resolve() / binary), '--candidate', str(args.candidate.resolve() / binary),
                   '--output', str(root / frontend), '--cpu', str(args.cpu), '--samples', '15']
        log = root / (frontend + '.log')
        with log.open('wb') as stream:
            result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT)
        row = {'frontend': frontend, 'command': command, 'exit_status': result.returncode, 'log_sha256': digest(log)}
        path = root / frontend / 'report.json'
        if path.exists():
            data = json.loads(path.read_text())
            row.update(cells=len(data['rows']), report_sha256=digest(path),
                passed=result.returncode == 0 and all(sorted(r['samples']['candidate'])[7] * 100 < sorted(r['samples']['baseline'])[7] * 101
                    and all(len(r['samples'][a]) == 15 and all(v > 0 for v in r['samples'][a]) for a in ['baseline', 'candidate']) for r in data['rows']),
                maximum_percent_change=max(r['percent_change'] for r in data['rows']))
        else:
            row['passed'] = False
        report['runs'].append(row)
        (root / 'qualification.json').write_text(json.dumps(report, indent=2) + '\n')
        print(frontend, 'PASS' if row['passed'] else 'FAIL', row.get('maximum_percent_change'), flush=True)
    report['status'] = 'passed' if all(r['passed'] for r in report['runs']) else 'failed'
    for arm in ['baseline', 'candidate']:
        for binary, info in manifests[arm]['data']['binaries'].items():
            assert digest(getattr(args, arm).resolve() / binary) == info['sha256']
    (root / 'qualification.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
