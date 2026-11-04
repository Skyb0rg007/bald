#!/usr/bin/env python3
"""Matched audit9 archive, as-needed and wrap instruction controls.

BASELINE CANDIDATE OUTPUT --profile DESCRIPTION [--calibrate] [--case NAME].
Build both binaries identically. Three alternating Callgrind pairs use the strict
<1% paired median budget. GCC LTO counts cover the linker parent, excluding the
compiler subprocess; other cases invoke the linker directly. Corrected cases
may intentionally change ELF bytes; functional regressions validate semantics.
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
parser.add_argument('--profile', required=True)
parser.add_argument('--calibrate', action='store_true')
parser.add_argument('--case', action='append')
args = parser.parse_args()
root = args.output.resolve()
root.mkdir(parents=True, exist_ok=True)
binaries = {'baseline': args.baseline.resolve(),
            'candidate': (args.baseline if args.calibrate else args.candidate).resolve()}
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='',
           VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
valgrind = shutil.which('valgrind') or '/workspace/tooling/valgrind/usr/bin/valgrind'
fixtures = []

def run(command):
    process = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True)
    if process.returncode:
        raise RuntimeError(f'{command}\n{process.stderr.decode(errors="replace")}')
    return process


def object_file(name, source, flags=()):
    source_path = root / (name + '.s')
    source_path.write_text(source + '\n.section .note.GNU-stack,"",@progbits\n')
    path = root / (name + '.o')
    run(['clang', '-c', *flags, source_path, '-o', path])
    fixtures.extend([source_path, path])
    return path.name


def archive(name, members):
    path = root / name
    path.unlink(missing_ok=True)
    run(['ar', 'rcs', path, *members])
    fixtures.append(path)
    return path.name


def library(name, source):
    obj = object_file(name, source, ['-fPIC'])
    path = root / (name + '.so')
    run(['clang', '-nostdlib', '-shared', '-Wl,-soname,' + path.name, obj, '-o', path])
    fixtures.append(path)
    return path.name

start = object_file('start', '.text\n.globl _start\n_start: ret\n' + ''.join(
    f'.globl symbol{i}\nsymbol{i}: ret\n' for i in range(12000)) + '.data\n' + ''.join(
    f'.quad symbol{i % 12000}\n' for i in range(100000)))
chain_start = object_file('chain-start', '.text\n.globl _start\n_start: call f0\nret\n')
members = [object_file(f'member{i}', f'.text\n.globl f{i}\nf{i}: ' +
                       (f'call f{i + 1}\n' if i < 127 else '') + 'ret\n') for i in range(128)]
chain = archive('chain.a', members)
first = library('first', '.text\n.globl foo\nfoo: ret\n')
second = library('second', '.text\n.globl foo\nfoo: jmp helper@PLT\n')
helper = archive('helper.a', [object_file('helper', '.text\n.globl helper\nhelper: ret\n')])
foo_start = object_file('foo-start', '.text\n.globl _start\n_start: call foo@PLT\nret\n')
wrapper = object_file('wrapper', '.text\n.globl __wrap_foo\n__wrap_foo: ret\n')
real_start = object_file('real-start', '.text\n.globl _start\n_start: call __real_foo\nret\n')
mock_member = object_file('mock-member', '.text\n.globl __wrap_foo\n__wrap_foo: ret\nmock_init: ret\n'
                          '.section .init_array,"aw",@init_array\n.quad mock_init\n')
real_member = object_file('real-member', '.text\n.globl foo\nfoo: ret\nreal_init: ret\n'
                          '.section .init_array,"aw",@init_array\n.quad real_init\n')
mock = archive('mock.a', [mock_member])
real = archive('real.a', [real_member])
needed_start = object_file('needed-start', '.text\n.globl _start\n_start: call needed0@PLT\nret\n')
needed_chain = [library(f'needed{i}', f'.text\n.globl needed{i}\nneeded{i}: ' +
                        (f'jmp needed{i + 1}@PLT\n' if i < 7 else 'jmp helper@PLT\n')) for i in range(8)]
# Compare the unchanged ordinary path and the two distinct wrapped lookup rules.
cases = {
    'ordinary-dense': ('ld', [start], False),
    'ordinary-archive128': ('ld', [chain_start, chain], False),
    'ordinary-static-wrap': ('ld.lld', [foo_start, wrapper, '--wrap=foo'], False),
    'as-needed-chain8': ('ld', [needed_start, '--as-needed', *needed_chain, helper], False),
    'as-needed-shadowed-provider': ('ld', [foo_start, '--as-needed', first, second, '--no-as-needed', helper], True),
    'lld-unused-wrapped-import': ('ld.lld', [foo_start, wrapper, '--wrap=foo', first], True),
    'lld-wrapper-extraction-order': ('ld.lld', [real_start, mock, real, '--wrap=foo'], True),
}
# GNU's plugin interface is measured directly, rather than profiling GCC's
# collect2 parent and accidentally excluding the linker. Capture its exact args.
main_c = root / 'lto-main.c'
main_c.write_text('int foo(void); int main(void) { return foo() != 41; }\n')
member_c = root / 'lto-member.c'
member_c.write_text('int counter; int foo(void) { return ++counter + 40; }\n')
run(['gcc', '-O2', '-c', main_c, '-o', 'lto-main.o'])
run(['gcc', '-O2', '-flto', '-fcommon', '-c', member_c, '-o', 'lto-member.o'])
lto_archive = archive('lto-member.a', ['lto-member.o'])
fixtures.extend([main_c, member_c, root / 'lto-main.o', root / 'lto-member.o'])
probe = run(['gcc', '-###', 'lto-main.o', lto_archive, '-o', root / 'out'])
collector = next(shlex.split(line) for line in probe.stderr.decode().splitlines()
                 if line.lstrip().startswith('/') and 'collect2' in line)
cases['gcc-common-archive'] = ('ld', collector[1:-2] if collector[-2:] == ['-o', str(root / 'out')]
                                       else collector[1:], False)
# collect2 places -o among its arguments, so remove it wherever it occurs.
link_args = cases['gcc-common-archive'][1]
link_args[:] = [arg for arg in link_args if not arg.startswith('-plugin-opt=-fresolution=')]
env['COLLECT_GCC'] = shutil.which('gcc')
env['COLLECT_GCC_OPTIONS'] = '-O2'
if '-o' in link_args:
    index = link_args.index('-o')
    del link_args[index:index + 2]

def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()

report = {'profile': args.profile, 'calibration': args.calibrate,
          'binary_sha256': {arm: digest(path) for arm, path in binaries.items()},
          'fixture_sha256': {p.name: digest(p) for p in fixtures},
          'runner_sha256': digest(Path(__file__)), 'cases': {},
          'execution': 'three alternating pairs, one worker, cache disabled, no fork',
          'limitations': 'GCC LTO counts exclude compiler subprocess instructions; no hardware wall-time claim.'}
drivers = {}
for arm, path in binaries.items():
    directory = root / arm
    directory.mkdir(exist_ok=True)
    for driver in ('ld', 'ld.lld'):
        target = directory / driver
        target.unlink(missing_ok=True)
        target.symlink_to(path)
        drivers[arm, driver] = target
for label, (driver, argv, changes_bytes) in cases.items():
    if args.case and label not in args.case:
        continue
    counts = {arm: [] for arm in binaries}
    hashes = {arm: [] for arm in binaries}
    commands = {arm: [drivers[arm, driver], '--no-fork', '--threads=1', *argv, '-o', root / 'out'] for arm in binaries}
    for pair in range(3):
        for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
            profile = root / f'{label}-{pair}-{arm}.callgrind'
            run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *commands[arm]])
            count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
            assert count > 0
            counts[arm].append(count)
            hashes[arm].append(digest(root / 'out'))
    increase = statistics.median((b / a - 1) * 100 for a, b in zip(counts['baseline'], counts['candidate']))
    equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
    report['cases'][label] = {'commands': {arm: list(map(str, cmd)) for arm, cmd in commands.items()},
                             'instructions': counts, 'output_sha256': hashes,
                             'output_change_expected': changes_bytes,
                             'outputs_equal': equal,
                             'paired_median_increase_percent': increase,
                             'strict_budget_pass': (abs(increase) if args.calibrate else increase) < 1,
                             'output_check_pass': equal or changes_bytes and not args.calibrate}
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(label, increase, flush=True)
report['binary_sha256_after'] = {arm: digest(path) for arm, path in binaries.items()}
report['fixture_sha256_after'] = {p.name: digest(p) for p in fixtures}
report['runner_sha256_after'] = digest(Path(__file__))
report['immutable_inputs'] = (report['binary_sha256'] == report['binary_sha256_after']
                              and report['fixture_sha256'] == report['fixture_sha256_after']
                              and report['runner_sha256'] == report['runner_sha256_after'])
report['passed'] = report['immutable_inputs'] and all(
    case['strict_budget_pass'] and case['output_check_pass'] for case in report['cases'].values())
(root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
if not report['passed']:
    raise SystemExit(1)
