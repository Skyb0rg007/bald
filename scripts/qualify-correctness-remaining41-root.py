#!/usr/bin/env python3
"""Run and retain all 58 root-owned remaining41 release performance cells."""
import argparse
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
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=27)
    args = parser.parse_args()
    root = args.output.resolve()
    assert not root.exists(), 'preserve earlier qualification attempts'
    root.mkdir(parents=True)
    # The original LTO harness selects min(affinity); inherit exactly this CPU.
    os.sched_setaffinity(0, {args.cpu})
    scripts = Path(__file__).resolve().parent
    manifests = {}
    for arm in ['baseline', 'candidate']:
        path = getattr(args, arm + '_manifest').resolve()
        data = json.loads(path.read_text())
        assert data.get('profile') in ('release', 'default release ThinLTO')
        assert data.get('default_features') is True and not data.get('development_only')
        for name in ['bald', 'bald-elf', 'bald-pe']:
            assert digest(getattr(args, arm).resolve() / name) == data['binaries'][name]['sha256']
        manifests[arm] = {'path': str(path), 'sha256': digest(path), 'data': data}
    suites = [('pe', 'bench-correctness-next50-pe.py', 12, 'bald-pe'),
              ('pe-batch', 'bench-correctness-next-batch50-pe.py', 4, 'bald-pe'),
              ('elf-lto', 'bench-correctness-next50-lto.py', 2, 'bald-elf'),
              ('elf-cache', 'bench-correctness-next50-cache.py', 3, 'bald-elf'),
              ('root-options', 'bench-correctness-remaining41-root.py', 8, None)]
    harnesses = [row[1] for row in suites] + [Path(__file__).name, 'bench_env.py',
                 'correctness_completion_support.py', 'correctness_elf_support.py',
                 'reference_lld.py', 'script_support.py']
    report = {'phase': 'performance', 'scope': '58 PE/LTO/ELF-cache/root-option cells',
              'pairs': 15, 'counter': 'instructions:u', 'strict_limit_percent': 1,
              'cpu': args.cpu, 'manifests': manifests, 'allow_gnu_end_padding': False,
              'harnesses': {name: digest(scripts / name) for name in harnesses}, 'runs': []}
    report['tools'] = {tool: subprocess.check_output([tool, '--version'], text=True).splitlines()[0]
                       for tool in ['clang', 'llvm-mc', 'llvm-ar', 'node', 'perf']}
    for suite, filename, expected, native in suites:
        for frontend in ['native', 'universal']:
            output = root / (suite + '-' + frontend)
            command = [sys.executable, str(scripts / filename)]
            if suite == 'root-options':
                command += ['--baseline', str(args.baseline.resolve()),
                            '--candidate', str(args.candidate.resolve()),
                            '--baseline-manifest', str(args.baseline_manifest.resolve()),
                            '--candidate-manifest', str(args.candidate_manifest.resolve()),
                            '--frontend', frontend]
            else:
                name = 'bald' if frontend == 'universal' else native
                command += [str(args.baseline.resolve() / name), str(args.candidate.resolve() / name)]
            command += ['--samples', '15', '--output', str(output)]
            if suite != 'elf-lto':
                command += ['--cpu', str(args.cpu)]
            if suite == 'elf-cache':
                command += ['--format', 'elf']
            log = root / (suite + '-' + frontend + '.log')
            with log.open('wb') as stream:
                result = subprocess.run(command, stdout=stream, stderr=subprocess.STDOUT)
            run = {'suite': suite, 'frontend': frontend, 'command': command,
                   'raw_directory': str(output), 'status': result.returncode,
                   'log_sha256': digest(log), 'expected_cells': expected}
            if (output / 'report.json').exists():
                data = json.loads((output / 'report.json').read_text())
                rows = data['rows']
                samples_valid = all(len(row['samples'][arm]) == 15
                                    and all(count > 0 for count in row['samples'][arm])
                                    for row in rows for arm in ['baseline', 'candidate'])
                run.update(report_sha256=digest(output / 'report.json'), cells=len(rows),
                           complete=len(rows) == expected, samples_valid=samples_valid,
                           cpu_valid=data['cpu'] == args.cpu,
                           rows=[{'case': row.get('case', row.get('mode')), 'mode': row.get('mode'),
                                  'percent_change': row['percent_change'], 'samples': row['samples'],
                                  'pass': row['percent_change'] < 1} for row in rows],
                           inputs={str(p.relative_to(output)): digest(p) for p in output.rglob('*')
                                   if p.is_file() and not p.is_symlink() and p.suffix in
                                   ['.s', '.c', '.o', '.obj', '.a', '.rsp', '.bin']},
                           raw_files={str(p.relative_to(output)): digest(p) for p in output.rglob('*')
                                      if p.is_file() and p.suffix in ['.perf', '.stderr']})
            report['runs'].append(run)
            (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
            print(suite, frontend, result.returncode, run.get('cells', 0), flush=True)
    report['cells'] = sum(run.get('cells', 0) for run in report['runs'])
    report['pass'] = report['cells'] == 58 and all(
        run['status'] == 0 and run.get('complete') and run.get('samples_valid') and run.get('cpu_valid')
        and all(row['pass'] for row in run['rows']) for run in report['runs'])
    (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['pass'] else 1)


if __name__ == '__main__':
    main()
