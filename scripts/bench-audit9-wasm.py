#!/usr/bin/env python3
"""Matched one-worker instruction checks for audit9 WASM retained-symbol repairs.

Arguments: BASELINE CANDIDATE OUTPUT_DIRECTORY. Build both using the same
optimized profile. Each control uses three alternating pairs; <1% paired median
instruction growth is the unchanged acceptance threshold. Functional symbol-table
validation belongs to audit9_wasm; fixed retained metadata intentionally differs.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('output', type=Path)
parser.add_argument('--profile', required=True, help='Exact matched build profile and overrides')
parser.add_argument('--calibrate', action='store_true', help='Measure baseline against itself')
options = parser.parse_args()
baseline, candidate = options.baseline.resolve(), options.candidate.resolve()
if options.calibrate:
    candidate = baseline
root = options.output.resolve()
root.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1',
           VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'

def run(args):
    result = subprocess.run(list(map(str, args)), cwd=root, env=env,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if result.returncode:
        raise RuntimeError(f'{args}:\n{result.stderr.decode(errors="replace")}')
    return result

source = root / 'dense.c'
source.write_text('int counter;\n' + ''.join(
    f'int f{i}(int x) {{ return x + {i} + counter; }}\n' for i in range(2000)))
run(['clang', '--target=wasm32-unknown-unknown', '-O2', '-c', source, '-o', root / 'dense.o'])
ctor = root / 'ctor.c'
ctor.write_text('int counter;\n__attribute__((constructor)) static void init(void) { counter = 5; }\n'
                'void __wasm_call_ctors(void);\nvoid _start(void) { __wasm_call_ctors(); }\n')
run(['clang', '--target=wasm32-unknown-unknown', '-O2', '-c', ctor, '-o', root / 'ctor.o'])
cases = {
    'ordinary-2000': ['--no-entry', '--export-all', 'dense.o'],
    'retained-2000': ['--emit-relocs', '--no-entry', '--export-all', 'dense.o'],
    'retained-abi-definitions': ['--emit-relocs', '--export=__stack_pointer', 'ctor.o'],
    'retained-export-table-only': ['--emit-relocs', '--no-entry', '--export=f0', '--export-table', 'dense.o'],
}
def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

binaries = {'baseline': baseline, 'candidate': candidate}
fixtures = [root / name for name in ['dense.c', 'dense.o', 'ctor.c', 'ctor.o']]
report = {'binary_sha256': {arm: digest(path) for arm, path in binaries.items()},
          'fixture_sha256': {path.name: digest(path) for path in fixtures},
          'runner_sha256': digest(Path(__file__)),
          'profile': options.profile,
          'calibration': options.calibrate,
          'execution': 'cache disabled; no fork; one worker; three alternating pairs',
          'cases': {}}
for label, args in cases.items():
    counts = {'baseline': [], 'candidate': []}
    hashes = {'baseline': [], 'candidate': []}
    commands = {arm: [path, '--wasm', '--threads=1', *args, '-o', root / 'out.wasm']
                for arm, path in [('baseline', baseline), ('candidate', candidate)]}
    for pair in range(3):
        for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
            profile = root / f'{label}-{pair}-{arm}.callgrind'
            run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *commands[arm]])
            counts[arm].append(int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1]))
            hashes[arm].append(hashlib.sha256((root / 'out.wasm').read_bytes()).hexdigest())
    assert all(count > 0 for values in counts.values() for count in values), 'missing instruction counts'
    increase = statistics.median((b / a - 1) * 100 for a, b in zip(counts['baseline'], counts['candidate']))
    report['cases'][label] = {'arguments': args, 'instructions': counts, 'output_sha256': hashes,
                             'paired_median_increase_percent': increase,
                             'strict_budget_pass': (abs(increase) if options.calibrate else increase) < 1,
                             'outputs_equal': len(set(hashes['baseline'] + hashes['candidate'])) == 1}
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(label, increase, flush=True)
report['binary_sha256_after'] = {arm: digest(path) for arm, path in binaries.items()}
report['fixture_sha256_after'] = {path.name: digest(path) for path in fixtures}
report['immutable_inputs'] = (report['binary_sha256'] == report['binary_sha256_after']
                              and report['fixture_sha256'] == report['fixture_sha256_after'])
report['passed'] = (report['immutable_inputs']
                    and all(case['strict_budget_pass'] for case in report['cases'].values())
                    and report['cases']['ordinary-2000']['outputs_equal'])
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
if not report['passed']:
    raise SystemExit(1)
