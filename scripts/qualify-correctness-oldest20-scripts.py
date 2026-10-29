#!/usr/bin/env python3
"""Qualify oldest20 script repairs, inherited contracts, and matched counters."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
from reference_lld import reference_lld_dir


def digest(path):
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=30)
    args = parser.parse_args()
    root = args.output.resolve()
    assert not root.exists(), 'preserve earlier qualification attempts'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {args.cpu})
    scripts = Path(__file__).resolve().parent
    report = {'status': 'running', 'ids': ['F1281', 'F1283', 'F1296', 'F1300'],
              'cpu': args.cpu, 'manifests': {}, 'correctness': [], 'performance': []}
    for arm in ['baseline', 'candidate']:
        path = getattr(args, arm + '_manifest').resolve()
        manifest = json.loads(path.read_text())
        assert manifest['profile'] == 'release'
        for name, metadata in manifest['binaries'].items():
            assert digest(getattr(args, arm).resolve() / name) == metadata['sha256']
        report['manifests'][arm] = {'path': str(path), 'sha256': digest(path), 'data': manifest}

    def invoke(name, command, category, environment=None):
        log = root / (name + '.log')
        with log.open('wb') as stream:
            result = subprocess.run(list(map(str, command)), stdout=stream, stderr=subprocess.STDOUT,
                                    env=environment, timeout=1200)
        row = {'name': name, 'command': list(map(str, command)), 'status': result.returncode,
               'log': str(log), 'log_sha256': digest(log)}
        report[category].append(row)
        (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
        print(name, result.returncode, flush=True)
        return row

    python = sys.executable
    for frontend in ['native', 'universal']:
        binary = args.candidate.resolve() / ('bald-elf' if frontend == 'native' else 'bald')
        environment = dict(os.environ, BALD_COMPLETION_ROUTES=str(root / ('routes-' + frontend + '.jsonl')),
                           BALD_OLDEST20_SCRIPT_CASES=str(root / ('cases-' + frontend + '.jsonl')))
        invoke('scoped-' + frontend, [python, scripts / 'test-correctness-oldest20-scripts.py', binary, '-v'], 'correctness', environment)
        invoke('prior-scripts-' + frontend, [python, scripts / 'test-correctness-remaining41-scripts.py', binary, '-v'], 'correctness', environment)
        invoke('prior-f435-' + frontend, [python, scripts / 'test-correctness-audit-arguments.py', binary,
               'Arguments.test_elf_F435_positional_script_and_defsym_follow_argument_order', '-v'], 'correctness', environment)
        invoke('prior-f1188-' + frontend, [python, scripts / 'test-correctness-next-batch50-elf.py', binary,
               'ElfSymbols.test_f1188_dropped_defsym_provider_is_not_zero', '-v'], 'correctness', environment)
        invoke('defined-phases-' + frontend, [python, scripts / 'test-correctness-defined-phases.py', '--bald', binary,
               '--out', root / ('defined-' + frontend)], 'correctness')
        invoke('memory-visibility-' + frontend, [python, scripts / 'test-correctness-memory-visibility.py', binary,
               '--out', root / ('memory-' + frontend + '.json')], 'correctness')
        invoke('z3-' + frontend, [python, scripts / 'test-z3-scripts.py', binary, '-v'], 'correctness')
        # The historical driver expects a colocated manifest. Alias its logical
        # names to immutable shipping binaries and record that mapping explicitly.
        aliases = root / ('prior-drivers-' + frontend)
        aliases.mkdir()
        candidate = report['manifests']['candidate']['data']
        mapping = {}
        for name in candidate['binaries']:
            target = args.candidate.resolve() / (name if frontend == 'native' else 'bald')
            (aliases / name).symlink_to(target)
            mapping[name] = {'path': str(target), 'sha256': digest(target)}
        (aliases / 'artifacts.json').write_text(json.dumps({'source': candidate['source_commit'],
            'frontend': frontend, 'producer_manifest': report['manifests']['candidate']['path'], 'binaries': mapping}, indent=2) + '\n')
        invoke('prior-f1047-' + frontend, [python, scripts / 'test-correctness-oldest50-args.py',
               '--bin-dir', aliases, '--reference-dir', reference_lld_dir(), '--work', root / ('f1047-' + frontend),
               'Arguments.test_f1047_numeric_defsym_follows_explicit_script_order', '-v'], 'correctness')
    common = ['--baseline', args.baseline.resolve(), '--candidate', args.candidate.resolve(),
              '--baseline-manifest', args.baseline_manifest.resolve(), '--candidate-manifest', args.candidate_manifest.resolve()]
    for frontend in ['native', 'universal']:
        output = root / ('performance-' + frontend)
        row = invoke('performance-' + frontend, [python, scripts / 'bench-correctness-oldest20-scripts.py',
                     *common, '--frontend', frontend, '--cpu', args.cpu, '--samples', '15', '--output', output], 'performance')
        row.update(report=str(output / 'report.json'), expected_cells=24)
    for arm in ['baseline', 'candidate']:
        for name, metadata in report['manifests'][arm]['data']['binaries'].items():
            assert digest(getattr(args, arm).resolve() / name) == metadata['sha256']
    report['harnesses'] = {name: digest(scripts / name) for name in [
        'test-correctness-oldest20-scripts.py', 'bench-correctness-oldest20-scripts.py',
        'qualify-correctness-oldest20-scripts.py', 'test-correctness-remaining41-scripts.py',
        'test-correctness-audit-arguments.py', 'test-correctness-next-batch50-elf.py',
        'test-correctness-defined-phases.py', 'test-correctness-memory-visibility.py',
        'test-z3-scripts.py', 'test-correctness-oldest50-args.py']}
    report['status'] = 'passed' if all(row['status'] == 0 for category in ['correctness', 'performance'] for row in report[category]) else 'failed'
    (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['status'] == 'passed' else 1)


if __name__ == '__main__':
    main()
