#!/usr/bin/env python3
"""Source/hash-bound root partition of the F1186–F1237 shipping qualification."""
import argparse
import gzip
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--baseline', type=Path, required=True)
    p.add_argument('--candidate', type=Path, required=True)
    p.add_argument('--baseline-manifest', type=Path, required=True)
    p.add_argument('--candidate-manifest', type=Path, required=True)
    p.add_argument('--output', type=Path, required=True)
    p.add_argument('--work', type=Path, required=True)
    p.add_argument('--cpu', type=int, default=27)
    p.add_argument('--correctness-only', action='store_true')
    a = p.parse_args()
    repo = Path(__file__).resolve().parents[1]
    a.output = a.output.resolve()
    a.output.mkdir(parents=True, exist_ok=True)
    a.work = a.work.resolve()
    a.work.mkdir(parents=True, exist_ok=True)
    assert not (a.output / 'qualification.json').exists(), 'preserve earlier qualification attempts'
    os.sched_setaffinity(0, {a.cpu})
    folders = {'baseline': a.baseline.resolve(), 'candidate': a.candidate.resolve()}
    manifests = {k: json.loads(path.read_text()) for k, path in
                 [('baseline', a.baseline_manifest), ('candidate', a.candidate_manifest)]}
    for arm in folders:
        for name, entry in manifests[arm]['binaries'].items():
            assert digest(folders[arm] / name) == entry['sha256'], (arm, name)
    commands = []
    for frontend in ['native', 'universal']:
        elf = folders['candidate'] / ('bald-elf' if frontend == 'native' else 'bald')
        wasm = folders['candidate'] / ('bald-wasm' if frontend == 'native' else 'bald')
        for name, script, binary in [
                ('layout', 'test-correctness-next-batch50-layout.py', elf),
                ('previous-unwind', 'test-correctness-f1145.py', elf),
                ('previous-lto', 'test-correctness-next50-lto.py', elf),
                ('previous-wasm', 'test-correctness-next50-wasm.py', wasm)]:
            commands.append((name + '-' + frontend, [sys.executable, 'scripts/' + script, str(binary), '-v']))
    (a.output / 'correctness-commands.json').write_text(json.dumps(dict(commands), indent=2) + '\n')
    report = {'source_commit': manifests['candidate']['source_commit'], 'cpu': a.cpu,
              'artifacts': manifests, 'correctness': {}, 'performance': {},
              'phase': 'correctness-only' if a.correctness_only else 'correctness-and-performance',
              'status': 'in_progress'}
    def run(name, command):
        result = subprocess.run(list(map(str, command)), cwd=repo, capture_output=True)
        with gzip.open(a.output / (name + '.log.gz'), 'wb') as stream:
            stream.write(result.stdout + result.stderr)
        print(name, result.returncode, flush=True)
        return result
    for name, command in commands:
        result = run('correctness-' + name, command)
        report['correctness'][name] = {'returncode': result.returncode}
        if result.returncode:
            print((result.stdout + result.stderr).decode(errors='replace'))
    if not a.correctness_only:
        perf = []
        for frontend in ['native', 'universal']:
            name = 'bald-elf' if frontend == 'native' else 'bald'
            for kind, script, flags in [
                ('layout', 'bench-correctness-next-batch50-layout.py', ['--baseline', folders['baseline'] / name,
                    '--candidate', folders['candidate'] / name, '--output']),
                ('elf-cache', 'bench-correctness-next50-cache.py', [folders['baseline'] / name,
                    folders['candidate'] / name, '--format', 'elf', '--output']),
                ('lto', 'bench-correctness-next50-lto.py', [folders['baseline'] / name,
                    folders['candidate'] / name, '--output'])]:
                label = kind + '-' + frontend
                work = a.work / label
                assert not work.exists(), work
                command = [sys.executable, 'scripts/' + script, *flags, work,
                           '--samples', '15']
                if kind != 'lto':
                    command += ['--cpu', str(a.cpu)]
                if kind == 'elf-cache':
                    command += ['--allow-gnu-end-padding']
                perf.append((label, command, work))
            name = 'bald-wasm' if frontend == 'native' else 'bald'
            label = 'wasm-' + frontend
            work = a.work / label
            assert not work.exists(), work
            perf.append((label, [sys.executable, 'scripts/bench-correctness-round2-wasm.py',
                folders['baseline'] / name, folders['candidate'] / name, '--out', work,
                '--samples', '15', '--balanced', '--cpu', str(a.cpu)], work))
        label = 'ordinary-unwind'
        work = a.work / label
        assert not work.exists(), work
        perf.append((label, [sys.executable, 'scripts/bench-correctness-next50-eh.py',
            '--baseline', folders['baseline'], '--candidate', folders['candidate'],
            '--baseline-manifest', a.baseline_manifest.resolve(), '--candidate-manifest', a.candidate_manifest.resolve(),
            '--output', work, '--samples', '15', '--cpu', str(a.cpu)], work))
        for label, command, work in perf:
            result = run(label, command)
            record = {'returncode': result.returncode, 'command': list(map(str, command))}
            if (work / 'report.json').exists():
                data = json.loads((work / 'report.json').read_text())
                rows = data.get('rows', [])
                record.update(cells=len(rows), all_pass=all(row['percent_change'] < 1 for row in rows),
                              maximum_change_percent=max((row['percent_change'] for row in rows), default=None))
                destination = a.output / label
                destination.mkdir(exist_ok=True)
                (destination / 'report.json').write_text(json.dumps(data, indent=2) + '\n')
                for path in work.rglob('*'):
                    if path.is_file() and path.suffix in ['.perf', '.stderr']:
                        target = destination / (str(path.relative_to(work)) + '.gz')
                        target.parent.mkdir(parents=True, exist_ok=True)
                        with gzip.open(target, 'wb') as stream:
                            stream.write(path.read_bytes())
            report['performance'][label] = record
            (a.output / 'progress.json').write_text(json.dumps(report, indent=2) + '\n')
    for arm in folders:
        for name, entry in manifests[arm]['binaries'].items():
            assert digest(folders[arm] / name) == entry['sha256'], (arm, name)
    good = all(v['returncode'] == 0 for v in report['correctness'].values())
    good &= all(v['returncode'] == 0 and v.get('all_pass', False) for v in report['performance'].values())
    report['status'] = 'passed' if good else 'failed'
    (a.output / 'qualification.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if good else 1


if __name__ == '__main__':
    raise SystemExit(main())
