#!/usr/bin/env python3
"""Bind oldest10 regressions and retained prior performance controls to shipping hashes."""
import argparse
from collections import defaultdict
import hashlib
import json
import os
from pathlib import Path
import subprocess
import statistics
import sys


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        p.add_argument('--' + name, type=Path, required=True)
    p.add_argument('--cpu', type=int, default=27)
    a = p.parse_args()
    root = a.output.resolve()
    assert not root.exists(), 'preserve earlier qualification attempts'
    root.mkdir(parents=True)
    scripts = Path(__file__).resolve().parent
    os.sched_setaffinity(0, {a.cpu})
    report = {'status': 'running', 'cpu': a.cpu, 'manifests': {}, 'correctness': [], 'performance': []}
    for arm in ['baseline', 'candidate']:
        path = getattr(a, arm + '_manifest').resolve()
        metadata = json.loads(path.read_text())
        assert metadata['profile'] == 'release'
        for name, binary in metadata['binaries'].items():
            assert digest(getattr(a, arm).resolve() / name) == binary['sha256']
        report['manifests'][arm] = {'path': str(path), 'sha256': digest(path), 'data': metadata}
    def invoke(name, command, category, environment=None):
        log = root / (name + '.log')
        with log.open('wb') as stream:
            result = subprocess.run(list(map(str, command)), stdout=stream, stderr=subprocess.STDOUT, env=environment)
        row = {'name': name, 'command': list(map(str, command)), 'status': result.returncode,
               'log': str(log), 'log_sha256': digest(log)}
        report[category].append(row)
        (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
        print(name, result.returncode, flush=True)
        if category == 'correctness' and result.returncode:
            report['status'] = 'failed'
            (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
            raise SystemExit(result.returncode)
        return row
    python = sys.executable
    for frontend in ['native', 'universal']:
        env = dict(os.environ, BALD_OLDEST10_ROOT_RECEIPTS=str(root / ('correctness-' + frontend + '.jsonl')), BALD_OLDEST20_RECEIPTS=str(root / ('correctness-' + frontend + '.jsonl')),
                   BALD_COMPLETION_ROUTES=str(root / ('routes-' + frontend + '.jsonl')))
        invoke('root-' + frontend, [python, scripts / 'test-correctness-oldest10-root.py', '--binaries', a.candidate, '--frontend', frontend, '-v'], 'correctness', env)
        invoke('prior-oldest20-' + frontend, [python, scripts / 'test-correctness-oldest20-root.py', '--binaries', a.candidate, '--frontend', frontend, '-v'], 'correctness', env)
        invoke('prior-options-' + frontend, [python, scripts / 'test-correctness-remaining41-root.py', '--binaries', a.candidate, '--frontend', frontend, '-v'], 'correctness', env)
        wasm = a.candidate.resolve() / ('bald-wasm' if frontend == 'native' else 'bald')
        invoke('prior-wasm-' + frontend, [python, scripts / 'test-correctness-f561-f567-wasm.py', wasm, '-v'], 'correctness', env)
    common = ['--baseline', a.baseline.resolve(), '--candidate', a.candidate.resolve(),
              '--baseline-manifest', a.baseline_manifest.resolve(), '--candidate-manifest', a.candidate_manifest.resolve()]
    for frontend in ['native', 'universal']:
        output = root / ('scoped-perf-' + frontend)
        row = invoke('scoped-perf-' + frontend, [python, scripts / 'bench-correctness-oldest10-root.py', *common,
                     '--frontend', frontend, '--pairs', '15', '--cpu', a.cpu, '--output', output], 'performance')
        row.update(report=str(output / 'report.json'), expected_cells=14)
        output = root / ('root-perf-' + frontend)
        row = invoke('root-perf-' + frontend, [python, scripts / 'bench-correctness-oldest20-root.py', *common,
                     '--frontend', frontend, '--samples', '15', '--cpu', a.cpu, '--output', output], 'performance')
        row.update(report=str(output / 'report.json'), expected_cells=12)
    output = root / 'broad'
    row = invoke('broad', [python, scripts / 'qualify-correctness-remaining41-broad.py', *common, '--cpu', a.cpu, '--output', output], 'performance')
    row.update(report=str(output / 'summary.json'), expected_cells=46)
    for frontend in ['native', 'universal']:
        output = root / ('architecture-' + frontend)
        binary = 'bald-elf' if frontend == 'native' else 'bald'
        row = invoke('architecture-' + frontend, [python, scripts / 'bench-correctness-remaining41-arch.py',
                     '--baseline', a.baseline.resolve() / binary, '--candidate', a.candidate.resolve() / binary,
                     '--pairs', '15', '--cpu', a.cpu, '--out', output], 'performance')
        row.update(report=str(output / 'report.json'), expected_cells=23)
    cells = []
    for path in root.rglob('report.json'):
        leaf = json.loads(path.read_text())
        if leaf.get('counter') != 'instructions:u':
            continue
        rows = leaf['rows']
        if rows and 'samples' not in rows[0]:
            grouped = defaultdict(lambda: {'baseline': [], 'candidate': []})
            for row in rows:
                grouped[row['case']][row['arm']].append(row['instructions'])
            rows = [{'case': case, 'samples': samples} for case, samples in grouped.items()]
        for row in rows:
            samples = row['samples']
            assert set(samples) == {'baseline', 'candidate'}
            assert all(len(values) == 15 and all(type(value) is int and value > 0 for value in values)
                       for values in samples.values())
            baseline, candidate = (statistics.median(samples[arm]) for arm in ['baseline', 'candidate'])
            cells.append({'report': str(path), 'case': row.get('case', row.get('mode')),
                          'pass': candidate * 100 < baseline * 101})
    assert len(cells) == 144, len(cells)
    report['instruction_controls'] = cells
    report['status'] = 'passed' if all(row['status'] == 0 for category in ['correctness', 'performance'] for row in report[category]) and all(row['pass'] for row in cells) else 'failed'
    report['harnesses'] = {str(path.name): digest(path) for path in scripts.glob('*correctness*oldest10*root.py')}
    (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['status'] == 'passed' else 1)


if __name__ == '__main__':
    main()
