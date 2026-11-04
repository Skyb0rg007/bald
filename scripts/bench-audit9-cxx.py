#!/usr/bin/env python3
"""Matched GNU C++ LTO controls: BASELINE CANDIDATE OUTPUT [--calibrate].

Both binaries must have identical optimized build settings. Three alternating
Callgrind pairs use one worker, disabled cache, no fork and a strict <1% median
instruction budget. Compiler subprocess instructions are excluded. The helper
binding fix changes output bytes; the no-pass-through control preserves binding.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import statistics
import subprocess

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument('baseline', type=Path)
parser.add_argument('candidate', type=Path)
parser.add_argument('output', type=Path)
parser.add_argument('--calibrate', action='store_true')
args = parser.parse_args()
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=True)
binaries = {'baseline': args.baseline.resolve(),
            'candidate': (args.baseline if args.calibrate else args.candidate).resolve()}
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='',
           COLLECT_GCC=shutil.which('g++'), COLLECT_GCC_OPTIONS='-O2 -flto',
           VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'


def run(command):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
    return result


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


source = root / 'helper.cc'
source.write_text('#include <cstdio>\n#include <cstdlib>\n'
                  'int main(int c, char** v) { '
                  'unsigned __int128 a = strtoull(v[0],0,0) + ((unsigned __int128)c << 70); '
                  'printf("%llu\\n", (unsigned long long)(a / (c + 3))); }\n')
run(['g++', '-O2', '-flto', '-c', source, '-o', 'helper.o'])
cases = {}
reference_imports = {}
for label, flags in (
    ('cxx-plugin-passthrough', []),
    ('cxx-no-passthrough', ['-nodefaultlibs', '-Wl,--as-needed', '-lgcc_s',
                            '-Wl,--no-as-needed', '-lgcc', '-lc']),
    ('cxx-shared-passthrough', ['-nodefaultlibs', '-Wl,-plugin-opt=-pass-through=-lgcc_s',
                               '-Wl,--as-needed', '-lgcc_s', '-Wl,--no-as-needed', '-lc']),
    ('cxx-kept-provider', ['-nodefaultlibs', '-Wl,--no-as-needed', '-lgcc_s', '-lgcc', '-lc']),
):
    probe = run(['g++', '-###', '-O2', '-flto', 'helper.o', *flags, '-o', root / 'out'])
    collector = next(shlex.split(line) for line in probe.stderr.decode().splitlines()
                     if line.lstrip().startswith('/') and 'collect2' in line)
    argv = [arg for arg in collector[1:] if not arg.startswith('-plugin-opt=-fresolution=')]
    if '-o' in argv:
        index = argv.index('-o')
        del argv[index:index + 2]
    cases[label] = argv
    run(['g++', '-O2', '-flto', 'helper.o', *flags, '-o', root / 'reference'])
    dynsym = run(['readelf', '-W', '--dyn-syms', 'reference']).stdout.decode()
    reference_imports[label] = any('UND __udivti3@GCC_3.0' in line for line in dynsym.splitlines())

drivers = {}
for arm, binary in binaries.items():
    directory = root / arm
    directory.mkdir(exist_ok=True)
    driver = directory / 'ld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary)
    drivers[arm] = driver
fixtures = [source, root / 'helper.o']
runner = Path(__file__).resolve()


def identities():
    return {'binaries': {arm: digest(path) for arm, path in binaries.items()},
            'fixtures': {p.name: digest(p) for p in fixtures}, 'runner': digest(runner)}


report = {'identities_before': identities(), 'calibration': args.calibrate, 'cases': {},
          'conditions': 'matching optimized binaries; one worker; cache off; no fork; '
                        'Callgrind linker parent instructions; compiler children excluded'}
for label, argv in cases.items():
    counts = {arm: [] for arm in binaries}
    hashes = {arm: [] for arm in binaries}
    imports = {arm: [] for arm in binaries}
    for pair in range(3):
        for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
            profile = root / f'{label}-{pair}-{arm}.callgrind'
            run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}',
                 drivers[arm], '--no-fork', '--threads=1', *argv, '-o', root / 'out'])
            count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
            assert count > 0
            counts[arm].append(count)
            hashes[arm].append(digest(root / 'out'))
            dynsym = run(['readelf', '-W', '--dyn-syms', 'out']).stdout.decode()
            imports[arm].append(any('UND __udivti3@GCC_3.0' in line for line in dynsym.splitlines()))
            assert run([root / 'out']).stdout.strip() == b'0'
    increase = statistics.median((b/a-1)*100 for a, b in zip(counts['baseline'], counts['candidate']))
    expected = imports['baseline'][0] if args.calibrate else reference_imports[label]
    binding_pass = len(set(imports['baseline'])) == 1 and all(value == expected for value in imports['candidate'])
    report['cases'][label] = {'arguments': argv, 'instructions': counts, 'output_sha256': hashes,
                            'imports_helper': imports, 'gnu_reference_imports_helper': reference_imports[label],
                            'binding_pass': binding_pass,
                            'paired_median_increase_percent': increase,
                            'strict_budget_pass': (abs(increase) if args.calibrate else increase) < 1}
    (root / 'report.json').write_text(json.dumps(report, indent=2)+'\n')
    print(label, increase, flush=True)
report['identities_after'] = identities()
report['immutable_inputs'] = report['identities_before'] == report['identities_after']
report['passed'] = report['immutable_inputs'] and all(
    case['strict_budget_pass'] and case['binding_pass'] for case in report['cases'].values())
(root / 'report.json').write_text(json.dumps(report, indent=2)+'\n')
if not report['passed']:
    raise SystemExit(1)
