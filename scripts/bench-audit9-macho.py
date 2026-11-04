#!/usr/bin/env python3
"""Matched audit9 Mach-O controls: BASELINE CANDIDATE OUTPUT_DIRECTORY [--case=NAME].

Use matching optimized binaries. Three alternating one-worker/cache-off pairs
must stay strictly below 1% median instruction growth. Run a same-binary pair
first for calibration. Corrected weak partial output and profile layout differ
intentionally; reference behavior is checked by audit9_macho/audit9_sweep.
LLVM helper subprocess instructions are excluded from index-only measurements.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import statistics
import subprocess
import sys

bins = {arm: Path(path).resolve() for arm, path in zip(('baseline', 'candidate'), sys.argv[1:3])}
root = Path(sys.argv[3]).resolve()
root.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1',
           VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind', DEBUGINFOD_URLS='')
valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
selected = {arg.split('=', 1)[1] for arg in sys.argv[4:] if arg.startswith('--case=')}

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

def run(args):
    result = subprocess.run(list(map(str, args)), cwd=root, env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError(f'{args}\n{result.stderr.decode(errors="replace")}')
    return result

for name in ('a', 'b'):
    path = root / f'{name}.cpp'
    path.write_text('template<int I> __attribute__((noinline)) int f(int x) { return x + I; }\n'
                    f'int {name}(int x) {{ return ' + '+'.join(f'f<{i}>(x)' for i in range(300)) + '; }\n')
    run(['clang++', '-target', 'x86_64-apple-macos13', '-O2', '-c', path, '-o', root / f'{name}.o'])
source = root / 'profile.s'
source.write_text('.section __TEXT,__text,regular,pure_instructions\n' + ''.join(
    f'.globl _f{i}\n.p2align 2\n_f{i}: nop\nnop\nret\n' for i in range(2000)) +
    '.subsections_via_symbols\n' + ''.join(f'.cg_profile _f{i}, _f{i+1}, {i+10}\n' for i in range(1999)))
run(['llvm-mc', '-triple=arm64-apple-macos13', '-filetype=obj', source, '-o', root / 'profile.o'])
(root / 'order.txt').write_text('_f1500\n_f1200\n_f1900\n')
(root / 'index.c').write_text('int f(int x) { return x+1; }\n')
run(['clang', '-target', 'arm64-apple-macos13', '-flto=thin', '-O2', '-c', root / 'index.c', '-o', root / 'index.o'])
run(['llvm-ar', 'rcs', root / 'libindex.a', root / 'index.o'])
base = ['-platform_version', 'macos', '13', '13', '-no_uuid']
cases = {
    'weak-partial-300': ['-arch', 'x86_64', *base, '-r', 'a.o', 'b.o', '-o', 'out'],
    'ordinary-weak-300': ['-arch', 'x86_64', *base, '-dylib', '-undefined', 'dynamic_lookup', 'a.o', '-o', 'out'],
    'profile-only-2000': ['-arch', 'arm64', *base, '-dylib', 'profile.o', '-o', 'out'],
    'profile-prefix-2000': ['-arch', 'arm64', *base, '-dylib', '-order_file', 'order.txt', 'profile.o', '-o', 'out'],
    'thin-index-member-suffix': ['-arch', 'arm64', *base, '-dylib', '-u', '_f', 'libindex.a',
                                  '--thinlto-index-only=objects.txt',
                                  '--thinlto-object-suffix-replace=.o;.native.o', '-o', 'out'],
}
drivers = {}
for arm, binary in bins.items():
    folder = root / arm
    folder.mkdir(exist_ok=True)
    driver = folder / 'ld64.lld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary)
    drivers[arm] = driver
fixture_paths = [root / name for name in ('a.cpp', 'b.cpp', 'a.o', 'b.o', 'profile.s', 'profile.o',
                                          'index.c', 'index.o', 'libindex.a', 'order.txt')]
runner = Path(__file__).resolve()
identities = {'binaries': {arm: digest(binary) for arm, binary in bins.items()},
              'fixtures': {p.name: digest(p) for p in fixture_paths}, 'runner': digest(runner)}
report = {'identities_before': identities, 'cases': {},
          'conditions': 'matching optimized profiles supplied by caller; one worker; cache off; no fork; '
                        'Callgrind parent instructions; helper subprocess instructions excluded'}
for name, args in cases.items():
    if selected and name not in selected:
        continue
    counts = {'baseline': [], 'candidate': []}
    outputs = {'baseline': [], 'candidate': []}
    output = root / ('objects.txt' if name.startswith('thin-index') else 'out')
    for pair in range(3):
        for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
            profile = root / f'{name}-{pair}-{arm}.callgrind'
            command = [drivers[arm], '--no-fork', '--threads=1', *args]
            run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *command])
            count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
            if count <= 0:
                raise RuntimeError('nonpositive Callgrind instruction count')
            counts[arm].append(count)
            outputs[arm].append(digest(output))
    delta = statistics.median((b/a-1)*100 for a, b in zip(counts['baseline'], counts['candidate']))
    report['cases'][name] = {'arguments': args, 'instructions': counts, 'paired_median_increase_percent': delta,
                            'strict_budget_pass': delta < 1, 'output_sha256': outputs,
                            'outputs_equal': len(set(outputs['baseline'] + outputs['candidate'])) == 1}
    (root / 'report.json').write_text(json.dumps(report, indent=2)+'\n')
    print(name, delta, flush=True)
after = {'binaries': {arm: digest(binary) for arm, binary in bins.items()},
         'fixtures': {p.name: digest(p) for p in fixture_paths}, 'runner': digest(runner)}
report['identities_after'] = after
report['identities_stable'] = identities == after
(root / 'report.json').write_text(json.dumps(report, indent=2)+'\n')
if identities != after:
    raise RuntimeError('binaries, fixtures or runner changed during measurement')
if not all(case['strict_budget_pass'] for case in report['cases'].values()):
    raise SystemExit(1)
