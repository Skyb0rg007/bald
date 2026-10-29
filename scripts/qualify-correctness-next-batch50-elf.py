#!/usr/bin/env python3
"""Source/hash-bound ELF symbol/archive qualification for F1186--F1237."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--cpu', type=int, default=29)
    parser.add_argument('--pairs', type=int, default=15)
    options = parser.parse_args()
    assert options.pairs > 0
    repo = Path(__file__).resolve().parents[1]
    output = options.output.resolve()
    output.mkdir(parents=True, exist_ok=True)
    assert not (output / 'progress.json').exists(), 'preserve earlier qualification attempts'
    os.sched_setaffinity(0, {options.cpu})
    folders = {'baseline': options.baseline.resolve(), 'candidate': options.candidate.resolve()}
    manifests = {arm: json.loads(path.read_text()) for arm, path in [
        ('baseline', options.baseline_manifest), ('candidate', options.candidate_manifest)]}
    def verify():
        for arm in folders:
            for binary in ['bald', 'bald-elf']:
                assert digest(folders[arm] / binary) == manifests[arm]['binaries'][binary]['sha256']
    verify()
    scripts = ['qualify-correctness-next-batch50-elf.py', 'test-correctness-next-batch50-elf.py',
               'bench-correctness-next-batch50-elf.py', 'bench-correctness-next50-elf.py']
    report = {'source_commit': manifests['candidate']['source_commit'], 'artifacts': manifests,
              'finding_ids': ['F1186','F1187','F1188','F1193','F1194','F1195','F1196','F1204',
                              'F1205','F1206','F1210','F1211','F1222','F1229','F1236'],
              'script_sha256': {name: digest(repo / 'scripts' / name) for name in scripts},
              'cpu': options.cpu, 'phase': 'qualification' if options.pairs == 15 else 'screen',
              'correctness': {}, 'performance': {}, 'status': 'in_progress'}
    def save():
        (output / 'progress.json').write_text(json.dumps(report, indent=2) + '\n')
    def run(label, command, environment=None):
        result = subprocess.run(list(map(str, command)), cwd=repo, env=environment, capture_output=True)
        with gzip.open(output / (label + '.log.gz'), 'wb') as stream:
            stream.write(result.stdout + result.stderr)
        print(label, result.returncode, flush=True)
        return result
    save()
    for frontend, binary in [('native', 'bald-elf'), ('universal', 'bald')]:
        routes = output / (frontend + '-routes.jsonl')
        command = [sys.executable, 'scripts/test-correctness-next-batch50-elf.py', folders['candidate'] / binary, '-v']
        result = run('correctness-' + frontend, command,
                     dict(os.environ, BALD_COMPLETION_ROUTES=str(routes)))
        text = (result.stdout + result.stderr).decode(errors='replace')
        match = re.search(r'Ran (\d+) tests?', text)
        entries = [json.loads(line) for line in routes.read_text().splitlines()] if routes.exists() else []
        record = {'command': list(map(str, command)), 'returncode': result.returncode,
                  'methods': int(match[1]) if match else 0, 'retained_calls': len(entries),
                  'actual_null_links': sum('bald: null-link:' in entry['stderr'] for entry in entries),
                  'routes_sha256': digest(routes) if routes.exists() else None}
        record['pass'] = (result.returncode == 0 and record['methods'] == 15
                          and record['retained_calls'] >= 30 and record['actual_null_links'] >= 11)
        if routes.exists():
            with gzip.open(output / (frontend + '-routes.jsonl.gz'), 'wb') as stream:
                stream.write(routes.read_bytes())
            routes.unlink()
        report['correctness'][frontend] = record
        save()
    for frontend, binary in [('native', 'bald-elf'), ('universal', 'bald')]:
        for kind, script, cells in [('dso', 'bench-correctness-next-batch50-elf.py', 8),
                                    ('archive', 'bench-correctness-next50-elf.py', 6)]:
            label = frontend + '-' + kind
            directory = output / label
            command = [sys.executable, 'scripts/' + script, '--baseline', folders['baseline'] / binary,
                       '--candidate', folders['candidate'] / binary, '--out', directory,
                       '--runs', str(options.pairs), '--cpu', str(options.cpu)]
            result = run(label, command)
            data = json.loads((directory / 'report.json').read_text()) if (directory / 'report.json').exists() else {}
            summary = data.get('summary', {})
            expected = {arm: manifests[arm]['binaries'][binary]['sha256'] for arm in folders}
            good = (result.returncode == 0 and len(summary) == cells and data.get('pairs') == options.pairs
                    and data.get('sha256') == expected and len(data.get('rows', [])) == cells * options.pairs * 2
                    and all(row['change_percent'] < 1 for row in summary.values()))
            report['performance'][label] = {'command': list(map(str, command)), 'pass': good,
                'cells': len(summary), 'report_sha256': digest(directory / 'report.json') if data else None,
                'maximum_change_percent': max((row['change_percent'] for row in summary.values()), default=None)}
            save()
    verify()
    good = all(row['pass'] for row in report['correctness'].values())
    good &= all(row['pass'] for row in report['performance'].values())
    report['status'] = 'passed' if good else 'failed'
    report['performance_cells'] = sum(row['cells'] for row in report['performance'].values())
    report['pairs_per_cell'] = options.pairs
    save()
    filename = 'qualification.json' if options.pairs == 15 else 'screen.json'
    (output / filename).write_text(json.dumps(report, indent=2) + '\n')
    return 0 if good else 1


if __name__ == '__main__':
    raise SystemExit(main())
