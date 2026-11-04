#!/usr/bin/env python3
"""Audit9 ELF layout controls: BASELINE CANDIDATE OUTPUT_DIRECTORY [PROFILE].

Three alternating instruction pairs, one worker, no cache/fork. Supplying the
same binary twice performs calibration (absolute <1%); candidate growth must
remain strictly below 1%. Expected byte changes are covered by audit9 tests.
"""
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys

binaries = dict(zip(('baseline', 'candidate'), (Path(p).resolve() for p in sys.argv[1:3])))
root = Path(sys.argv[3]).resolve()
root.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1', DEBUGINFOD_URLS='',
           VALGRIND_LIB='/workspace/tooling/valgrind/usr/libexec/valgrind')
valgrind = '/workspace/tooling/valgrind/usr/bin/valgrind'

def digest(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def run(command):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
    return result

def obj(name, source, target='x86_64-linux-gnu'):
    path = root / (name + '.s')
    path.write_text(source)
    out = path.with_suffix('.o')
    run(['clang', '-target', target, '-c', path, '-o', out])
    return str(out)

code = obj('code', '.globl _start\n.text\n_start: ret\n' + ''.join(
    f'.globl f{i}\nf{i}: ret\n' for i in range(2000)))
data = obj('data', '.data\n.quad 7\n')
caller = obj('caller', '.text\n.globl f\nf: call external@PLT\nret\n')
arm = obj('arm', '.syntax unified\n.text\n.globl _start\n_start: bx lr\n', 'armv7a-linux-gnueabi')
(root / 'arm.ld').write_text('SECTIONS { . = 0x8000; .text : { *(.text) }\n'
    '.data : { *(.data) } .bss : { *(.bss) } .ARM.attributes 0 : { *(.ARM.attributes) }\n'
    '.plt : { *(.iplt) *(.rel.iplt) *(.igot.plt) } /DISCARD/ : { *(.note.GNU-stack) } }\n')
(root / 'plt.ld').write_text('SECTIONS { . = SIZEOF_HEADERS; .hash : { *(.hash) }\n'
    '.gnu.hash : { *(.gnu.hash) } .dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) }\n'
    '.rela.plt : { *(.rela.plt) } . = ALIGN(0x1000); .plt : { *(.plt) }\n'
    '.absent_code : { *(.plt.sec) *(.iplt) *(.glink) } .text : { *(.text) }\n'
    '. = ALIGN(0x1000); .dynamic : { *(.dynamic) } .got.plt : { *(.got.plt) } }\n')
provider = obj('provider', '.text\n.globl external\nexternal: ret\n')
run([binaries['baseline'], '--no-fork', '--threads=1', '-shared', provider, '-o', root / 'library.so'])
(root / 'subdir').mkdir(exist_ok=True)
(root / 'subdir' / 'library.so').write_bytes((root / 'library.so').read_bytes())
cases = {
    'nmagic-code2000': ('ld', ['-n', code], True),
    'nmagic-data2000': ('ld', ['-n', code, data], False),
    'lld-absent-synthetic-code': ('ld.lld', ['-shared', '-T', str(root / 'plt.ld'), caller], True),
    'arm-orphan-diagnostics': ('ld', ['--orphan-handling=warn', '-T', str(root / 'arm.ld'), arm], False),
    'lld-exact-library-subdir': ('ld.lld', ['-shared', caller, '-L' + str(root), '-l:subdir/library.so'], True),
}
initial = {arm: digest(path) for arm, path in binaries.items()}
calibration = initial['baseline'] == initial['candidate']
report = {'binary_sha256': initial, 'runner_sha256': digest(__file__),
    'profile': sys.argv[4] if len(sys.argv) > 4 else 'caller-supplied matched optimized builds',
    'pairs': 3, 'threads': 1, 'cache': False, 'fork': False,
    'instruction_budget_percent_strict': 1, 'same_binary_calibration': calibration,
    'limitations': 'Parent-process instruction counts on synthetic controls; no wall-time or universal equivalence claim.',
    'fixture_sha256': {p.name: digest(p) for p in root.iterdir() if p.suffix in ('.s', '.o', '.ld', '.so')},
    'cases': {}}
for name, (personality, args, changed) in cases.items():
    commands = {}
    for arm, binary in binaries.items():
        folder = root / arm
        folder.mkdir(exist_ok=True)
        driver = folder / personality
        driver.unlink(missing_ok=True)
        driver.symlink_to(binary)
        commands[arm] = [driver, '--no-fork', '--threads=1', *args, '-o', root / 'output']
    counts = {arm: [] for arm in binaries}
    hashes = {arm: [] for arm in binaries}
    for pair in range(3):
        for arm in (('baseline', 'candidate') if pair % 2 == 0 else ('candidate', 'baseline')):
            profile = root / f'{name}-{pair}-{arm}.cg'
            result = run([valgrind, '--tool=callgrind', f'--callgrind-out-file={profile}', *commands[arm]])
            (root / f'{name}-{pair}-{arm}.log').write_bytes(result.stdout + result.stderr)
            count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1])
            if count <= 0:
                raise RuntimeError('Nonpositive instruction count')
            counts[arm].append(count)
            hashes[arm].append(digest(root / 'output'))
    delta = statistics.median(b / a - 1 for a, b in zip(counts['baseline'], counts['candidate'])) * 100
    equal = len(set(hashes['baseline'] + hashes['candidate'])) == 1
    stable = all(len(set(values)) == 1 for values in hashes.values())
    budget = abs(delta) < 1 if calibration else delta < 1
    report['cases'][name] = {'arguments': args, 'instructions': counts, 'output_sha256': hashes,
        'paired_median_percent': delta, 'outputs_equal': equal, 'stable_per_arm': stable,
        'intentional_output_change': changed and not calibration,
        'pass': budget and stable and (equal or changed and not calibration)}
    if initial != {arm: digest(path) for arm, path in binaries.items()}:
        raise RuntimeError('Measured binary changed')
    (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')
    print(name, delta, report['cases'][name]['pass'], flush=True)
if not all(case['pass'] for case in report['cases'].values()):
    raise SystemExit(1)
