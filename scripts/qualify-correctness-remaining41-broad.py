#!/usr/bin/env python3
"""Bind unchanged-format controls to the remaining41 release artifact manifests."""
import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys


def digest(path):
    with path.open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--baseline', type=Path, required=True)
    parser.add_argument('--candidate', type=Path, required=True)
    parser.add_argument('--baseline-manifest', type=Path, required=True)
    parser.add_argument('--candidate-manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=30)
    args = parser.parse_args()
    root = args.output.resolve()
    assert not root.exists(), 'preserve earlier qualification attempts'
    root.mkdir(parents=True)
    scripts = Path(__file__).resolve().parent
    manifests = {}
    for arm in ['baseline', 'candidate']:
        path = getattr(args, arm + '_manifest').resolve()
        data = json.loads(path.read_text())
        assert data.get('profile') in ('release', 'default release ThinLTO')
        assert data.get('default_features') is True and not data.get('development_only')
        for name in ['bald', 'bald-macho', 'bald-wasm']:
            assert digest(getattr(args, arm).resolve() / name) == data['binaries'][name]['sha256']
        manifests[arm] = {'path': str(path), 'sha256': digest(path), 'data': data}
    harnesses = ['bench-correctness-next50-macho.py', 'bench-correctness-next50-cache.py',
                 'bench-correctness-round2-wasm.py', 'bench_env.py',
                 'correctness_completion_support.py', 'correctness_elf_support.py',
                 'reference_lld.py', 'script_support.py', Path(__file__).name]
    report = {'phase': 'performance', 'scope': '46 unchanged Mach-O/Wasm cells',
              'pairs': 15, 'counter': 'instructions:u', 'strict_limit_percent': 1,
              'cpu': args.cpu, 'manifests': manifests,
              'harnesses': {name: digest(scripts / name) for name in harnesses}, 'runs': []}
    report['tools'] = {tool: subprocess.check_output([tool, '--version'], text=True).splitlines()[0]
                       for tool in ['clang', 'llvm-ar', 'node', 'perf']}
    for suite, filename, expected in [('macho', harnesses[0], 16),
                                       ('macho-cache', harnesses[1], 3),
                                       ('wasm', harnesses[2], 4)]:
        for frontend in ['native', 'universal']:
            name = 'bald' if frontend == 'universal' else 'bald-wasm' if suite == 'wasm' else 'bald-macho'
            output = root / (suite + '-' + frontend)
            command = [sys.executable, str(scripts / filename),
                       str(args.baseline.resolve() / name), str(args.candidate.resolve() / name),
                       '--samples', '15', '--cpu', str(args.cpu),
                       '--out' if suite == 'wasm' else '--output', str(output)]
            if suite == 'macho-cache':
                command += ['--format', 'macho']
            if suite == 'wasm':
                command += ['--balanced']
            log = root / (suite + '-' + frontend + '.log')
            with log.open('wb') as stream:
                result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT)
            run = {'suite': suite, 'frontend': frontend, 'command': command,
                   'status': result.returncode, 'log_sha256': digest(log)}
            if (output / 'report.json').exists():
                data = json.loads((output / 'report.json').read_text())
                rows = data['rows']
                assert all(len(row['samples'][arm]) == 15
                           and all(count > 0 for count in row['samples'][arm])
                           for row in rows for arm in ['baseline', 'candidate'])
                run.update(report_sha256=digest(output / 'report.json'), cells=len(rows),
                           complete=len(rows) == expected,
                           rows=[{'case': row['case'], 'arch': row.get('arch'),
                                  'percent_change': row['percent_change'],
                                  'samples': row['samples'],
                                  'pass': row['percent_change'] < 1} for row in rows],
                           inputs={str(p.relative_to(output)): digest(p) for p in output.rglob('*')
                                   if p.is_file() and not p.is_symlink() and p.suffix in ['.s', '.c', '.m', '.o', '.a']})
            report['runs'].append(run)
            (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
            print(suite, frontend, result.returncode, run.get('cells', 0), flush=True)
    report['pass'] = all(run['status'] == 0 and run.get('complete')
                         and all(row['pass'] for row in run['rows']) for run in report['runs'])
    (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['pass'] else 1)


if __name__ == '__main__':
    main()
