#!/usr/bin/env python3
"""Qualify oldest10 format repairs on immutable all-five shipping artifacts."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys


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
    assert not root.exists(), 'preserve previous qualifications'
    root.mkdir(parents=True)
    os.sched_setaffinity(0, {args.cpu})
    scripts = Path(__file__).resolve().parent
    names = ['test-correctness-oldest10-formats.py', 'bench-correctness-oldest10-formats.py',
             'qualify-correctness-oldest10-formats.py', 'test-correctness-second50-wasm-lto.py',
             'test-correctness-f578-macho.py', 'test-correctness-round2-macho-repairs.py']
    report = {'status': 'running', 'ids': ['F1303', 'F1305', 'F1306'], 'cpu': args.cpu,
              'manifests': {}, 'harnesses': {name: digest(scripts / name) for name in names},
              'correctness': [], 'performance': []}
    for arm in ['baseline', 'candidate']:
        path = getattr(args, arm + '_manifest').resolve()
        data = json.loads(path.read_text())
        assert data['profile'] == 'release'
        for name, item in data['binaries'].items():
            assert digest(getattr(args, arm).resolve() / name) == item['sha256']
        report['manifests'][arm] = {'path': str(path), 'sha256': digest(path), 'data': data}

    def invoke(name, command, category, env=None):
        log = root / (name + '.log')
        with log.open('wb') as stream:
            result = subprocess.run(list(map(str, command)), stdout=stream, stderr=subprocess.STDOUT,
                                    env=env, timeout=1200)
        report[category].append({'name': name, 'command': list(map(str, command)), 'status': result.returncode,
                                 'log': str(log), 'sha256': digest(log)})
        (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
        print(name, result.returncode, flush=True)

    for frontend in ['native', 'universal']:
        folder = args.candidate.resolve()
        wasm = folder / ('bald-wasm' if frontend == 'native' else 'bald')
        macho = folder / ('bald-macho' if frontend == 'native' else 'bald')
        env = dict(os.environ, BALD_COMPLETION_ROUTES=str(root / ('routes-' + frontend + '.jsonl')),
                   BALD_OLDEST10_FORMAT_CASES=str(root / ('cases-' + frontend + '.jsonl')))
        invoke('scoped-' + frontend, [sys.executable, scripts / names[0], folder / 'bald',
               *(['--native-dir', folder] if frontend == 'native' else []), '-v'], 'correctness', env)
        invoke('prior-wasm-' + frontend, [sys.executable, scripts / names[3], wasm,
               'Repairs.test_f1091_shared_tls_got_global_indices',
               'Repairs.test_f1093_partial_lto_preserves_static_and_pic_models',
               'Repairs.test_f1094_distinct_symbols_sharing_function_import', '-v'], 'correctness', env)
        invoke('prior-macho-' + frontend, [sys.executable, scripts / names[4], macho,
               'MachoCases.test_f596_input_and_synthetic_rename_order',
               'MachoCases.test_f596_renamed_pieces_merge_and_relocations_follow',
               'MachoCases.test_f602_boolean_joined_spellings_keep_driver_validation',
               'MachoCases.test_f602_compatible_options_and_effective_lto_override', '-v'], 'correctness', env)
        invoke('prior-rename-' + frontend, [sys.executable, scripts / names[5], macho,
               'Repairs.test_F805_rename_maps_use_last_source_once', '-v'], 'correctness', env)
    for frontend in ['native', 'universal']:
        invoke('performance-' + frontend, [sys.executable, scripts / names[1],
               '--baseline', args.baseline.resolve(), '--candidate', args.candidate.resolve(),
               '--baseline-manifest', args.baseline_manifest.resolve(),
               '--candidate-manifest', args.candidate_manifest.resolve(), '--frontend', frontend,
               '--cpu', args.cpu, '--samples', '15', '--output', root / ('performance-' + frontend)], 'performance')
    for arm in ['baseline', 'candidate']:
        for name, item in report['manifests'][arm]['data']['binaries'].items():
            assert digest(getattr(args, arm).resolve() / name) == item['sha256']
    assert report['harnesses'] == {name: digest(scripts / name) for name in names}
    report['status'] = 'passed' if all(row['status'] == 0 for group in ['correctness', 'performance'] for row in report[group]) else 'failed'
    (root / 'summary.json').write_text(json.dumps(report, indent=2) + '\n')
    raise SystemExit(0 if report['status'] == 'passed' else 1)


if __name__ == '__main__':
    main()
