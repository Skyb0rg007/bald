#!/usr/bin/env python3
"""Qualify scoped ELF repairs and existing resolution/provenance controls."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ['baseline', 'candidate', 'baseline-manifest', 'candidate-manifest', 'output']:
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--cpu', type=int, default=29)
    parser.add_argument('--phase', choices=['correctness', 'performance'], required=True)
    args = parser.parse_args()
    root = args.output.resolve()
    assert not root.exists(), 'preserve previous evidence'
    root.mkdir(parents=True)
    scripts = Path(__file__).resolve().parent
    manifests = {}
    for arm in ['baseline', 'candidate']:
        path = getattr(args, arm + '_manifest').resolve()
        data = json.loads(path.read_text())
        for binary in ['bald', 'bald-elf', 'bald-macho', 'bald-pe', 'bald-wasm']:
            assert digest(getattr(args, arm).resolve() / binary) == data['binaries'][binary]['sha256']
        manifests[arm] = {'path': str(path), 'sha256': digest(path), 'data': data}
    llvm_config = Path(os.environ.get('LLVM_CONFIG') or shutil.which('llvm-config')).resolve()
    plugin = llvm_config.parent.parent / 'lib/LLVMgold.so'
    assert plugin.is_file(), plugin
    report = {'phase': args.phase, 'scope': ['F1307', 'F1308', 'F1309', 'F1310'],
              'counter': 'instructions:u', 'pairs': 15, 'strict_limit_percent': 1,
              'manifests': manifests, 'runs': [], 'harnesses': {},
              'reference_llvm_plugin': {'llvm_config': str(llvm_config), 'path': str(plugin), 'sha256': digest(plugin)}}
    suites = ([('scoped', 'test-correctness-oldest10-elf.py', []),
               ('previous20-elf', 'test-correctness-oldest20-elf.py', []),
               ('previous41-resolve', 'test-correctness-remaining41-resolve.py', []),
               ('type-history', 'test-correctness-remaining41-type-history.py', []),
               ('common-completion', 'test-correctness-common-completion.py', []),
               ('common-direct', 'test-correctness-remaining41-common-direct.py', []),
               ('incoming-common-chronology', 'test-correctness-oldest50-arch.py', ['-k', 'f534']),
               ('absolute-data-provenance', 'test-correctness-401-assigned.py', []),
               ('discarded-comdat-metadata', 'test-correctness-next-batch50-layout.py', ['-k', 'f1237']),
               ('excluded-references', 'test-correctness-remaining41-root.py', ['-k', 'F1238']),
               ('canonical-thinlto-artifacts', 'test-correctness-round2-lto-repro.py', ['-k', 'F858'])]
              if args.phase == 'correctness' else
              [('scoped', 'bench-correctness-oldest10-elf.py', []),
               ('previous20-elf', 'bench-correctness-oldest20-elf.py', []),
               ('previous41-resolve', 'bench-correctness-remaining41-resolve.py', []),
               ('shared-growth', 'bench-correctness-oldest20-elf-shared.py', [])])
    for filename in [*[suite[1] for suite in suites], 'bench_env.py', 'correctness_completion_support.py',
                     'correctness_elf_support.py', 'correctness_remaining41_resolve_support.py',
                     'reference_lld.py', 'script_support.py', Path(__file__).name]:
        report['harnesses'][filename] = digest(scripts / filename)
    for frontend, binary in [('native', 'bald-elf'), ('universal', 'bald')]:
        for label, filename, extra in suites:
            output = root / (label + '-' + frontend)
            log = root / (label + '-' + frontend + '.log')
            routes = root / (label + '-' + frontend + '-routes.jsonl')
            if args.phase == 'correctness':
                binary_options = (['--binaries', str(args.candidate.resolve()), '--frontend', frontend]
                                  if label == 'excluded-references' else [str(args.candidate.resolve() / binary)])
                command = ['taskset', '-c', str(args.cpu), sys.executable, str(scripts / filename),
                           *binary_options, '-v', *extra]
            else:
                command = [sys.executable, str(scripts / filename), '--baseline', str(args.baseline.resolve() / binary),
                           '--candidate', str(args.candidate.resolve() / binary), '--output', str(output),
                           '--cpu', str(args.cpu), '--samples', '15', *extra]
            with log.open('wb') as stream:
                result = subprocess.run(command, env=dict(os.environ, BALD_COMPLETION_ROUTES=str(routes), LLVM_CONFIG=str(llvm_config)),
                                        stdout=stream, stderr=subprocess.STDOUT)
            row = {'suite': label, 'frontend': frontend, 'command': command,
                   'exit_status': result.returncode, 'log_sha256': digest(log)}
            if args.phase == 'correctness':
                text = log.read_text()
                count = re.search(r'Ran (\d+) tests?', text)
                row.update(methods=int(count[1]) if count else None, passed=result.returncode == 0 and '\nOK' in text)
                if routes.exists():
                    entries = [json.loads(line) for line in routes.read_text().splitlines()]
                    row.update(routes=len(entries), route_statuses=sorted(set(entry['status'] for entry in entries)),
                               routes_sha256=digest(routes))
                    # Existing negative controls deliberately retain refused
                    # warm routes; their unittest assertions check those codes.
                    if label == 'scoped':
                        row['passed'] &= all(entry['status'] == 0 for entry in entries)
            elif (output / 'report.json').exists():
                data = json.loads((output / 'report.json').read_text())
                rows = data['rows']
                row.update(cells=len(rows), report_sha256=digest(output / 'report.json'),
                           maximum_percent_change=max(cell['percent_change'] for cell in rows),
                           passed=result.returncode == 0 and all(sorted(cell['samples']['candidate'])[7] * 100 < sorted(cell['samples']['baseline'])[7] * 101 and all(len(cell['samples'][arm]) == 15
                               and all(count > 0 for count in cell['samples'][arm]) for arm in ['baseline', 'candidate']) for cell in rows))
            else:
                row['passed'] = False
            report['runs'].append(row)
            report['status'] = 'running'
            (root / 'qualification.json').write_text(json.dumps(report, indent=2) + '\n')
            print(label, frontend, 'PASS' if row['passed'] else 'FAIL', flush=True)
    report['total_methods' if args.phase == 'correctness' else 'total_cells'] = sum(
        row.get('methods' if args.phase == 'correctness' else 'cells', 0) or 0 for row in report['runs'])
    report['status'] = 'passed' if all(row['passed'] for row in report['runs']) else 'failed'
    for arm in ['baseline', 'candidate']:
        for binary in ['bald', 'bald-elf', 'bald-macho', 'bald-pe', 'bald-wasm']:
            assert digest(getattr(args, arm).resolve() / binary) == manifests[arm]['data']['binaries'][binary]['sha256']
    (root / 'qualification.json').write_text(json.dumps(report, indent=2) + '\n')
    return 0 if report['status'] == 'passed' else 1


if __name__ == '__main__':
    raise SystemExit(main())
