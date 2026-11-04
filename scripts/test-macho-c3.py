#!/usr/bin/env python3
"""Compare Mach-O C3 fast paths and rejected graph shapes against pinned LLD."""
import argparse
import json
import os
from pathlib import Path
import re
import subprocess

p = argparse.ArgumentParser(description=__doc__)
p.add_argument('candidate', type=Path)
p.add_argument('reference', type=Path)
p.add_argument('output', type=Path)
a = p.parse_args()
root = a.output.resolve()
root.mkdir(parents=True, exist_ok=True)
env = dict(os.environ, BALD_CACHE='0', RAYON_NUM_THREADS='1')

def run(command):
    result = subprocess.run(list(map(str, command)), cwd=root, env=env, capture_output=True, timeout=120)
    if result.returncode:
        raise RuntimeError(f'{command}\n{result.stderr.decode(errors="replace")}')
    return result.stdout.decode()

drivers = {}
for arm, binary in [('candidate', a.candidate), ('reference', a.reference)]:
    folder = root / arm
    folder.mkdir(exist_ok=True)
    driver = folder / 'ld64.lld'
    driver.unlink(missing_ok=True)
    driver.symlink_to(binary.resolve())
    drivers[arm] = driver

def assemble(name, functions, edges, weak=()):
    source = root / f'{name}.s'
    source.write_text('.section __TEXT,__text,regular,pure_instructions\n' + ''.join(
        f'.globl _f{i}\n' + (f'.weak_definition _f{i}\n' if i in weak else '') +
        f'.p2align 2\n_f{i}: nop\nnop\nret\n' for i in functions) +
        '.subsections_via_symbols\n' + ''.join(f'.globl _f{i}\n' for i in sorted({n for x, y, _ in edges for n in [x, y]} - set(functions))) +
        ''.join(f'.cg_profile _f{x}, _f{y}, {w}\n' for x, y, w in edges))
    obj = source.with_suffix('.o')
    run(['llvm-mc', '-triple=arm64-apple-macos13', '-filetype=obj', source, '-o', obj])
    return obj

# Arithmetic saturation is checked against the canonical safe C3 unit
# tests; this reference matrix uses bounded counts shared with LLD.
cases = {
    'chain': [(i, i+1, i+1) for i in range(7)],
    'ties': [(i, i+1, 1) for i in range(7)],
    'descending': [(i, i+1, 8-i) for i in range(7)],
    'branch': [(0, 1, 5), (0, 2, 8), (2, 3, 10)],
    'join': [(0, 2, 5), (1, 2, 5), (2, 3, 10)],
    'cycle': [(0, 1, 8), (1, 2, 9), (2, 0, 10)],
    'disconnected': [(0, 1, 5), (2, 3, 10)],
    'duplicate': [(0, 1, 2), (0, 1, 3), (1, 2, 6)],
    'self': [(0, 0, 10000), (0, 1, 1), (1, 2, 2)],
    'zero': [(0, 1, 0), (1, 2, 0)],
    'small-share': [(0, 2, 1000), (1, 2, 1), (1, 3, 900)],
    'long-chain': [(i, i+1, i+10) for i in range(1999)],
    'forward-ties': [(i, i+1, 1) for i in range(15)],
    'large-order': [(i, i+1, 1) for i in range(63)],
    'alternating-keys': [],
    'cross-object': [(0, 1, 10), (1, 2, 20)],
    'weak-winner': [(0, 1, 10), (1, 2, 20)],
}
report = {}
failures = []
for name, edges in cases.items():
    # Permute definitions independently of logical call order and include
    # unprofiled functions whose fallback positions must remain defined.
    if name == 'alternating-keys':
        source = root / 'alternating.s'
        source.write_text(''.join(f'.section __TEXT,__{section},regular,pure_instructions\n' + ''.join(f'.globl _f{i}\n_f{i}: nop\nnop\nret\n' for i in indices) for section, indices in [('a', [0, 1]), ('b', [2, 3]), ('c', [4, 5])]) + '.subsections_via_symbols\n')
        obj = source.with_suffix('.o')
        run(['llvm-mc', '-triple=arm64-apple-macos13', '-filetype=obj', source, '-o', obj])
        objects = [obj]
    elif name in ['long-chain', 'forward-ties', 'large-order']:
        objects = [assemble(name, range(2000 if name == 'long-chain' else 64 if name == 'large-order' else 16), edges)]
    elif name in ['cross-object', 'weak-winner']:
        first = [0, 1, 2] if name == 'weak-winner' else [0, 2]
        objects = [assemble(name, first, edges, weak=[1]), assemble(name + '-other', [1], [])]
    else:
        objects = [assemble(name, [5, 2, 8, 0, 7, 3, 1, 6, 4], list(reversed(edges)))]
    for prefix in [False, True]:
        key = name + ('-prefix' if prefix else '')
        (root / 'order.txt').write_text(''.join(f'_f{i}\n' for i in range(39, -1, -1)) if name == 'large-order' else '_f1500\n_f1200\n_f1900\n' if name == 'long-chain' else '_f2\n_f0\n' if name in ['cross-object', 'weak-winner'] else '_f5\n_f2\n')
        orders = {}
        for arm, driver in drivers.items():
            image = root / f'{arm}-{key}.dylib'
            options = ['-order_file', root / 'order.txt'] if prefix else []
            if name == 'alternating-keys':
                options += ['-rename_section', '__TEXT', '__c', '__TEXT', '__a']
            run([driver, '-arch', 'arm64', '-platform_version', 'macos', '13', '13',
                 '-no_uuid', '-dylib', *options, *objects, '-o', image])
            text = run(['llvm-nm', '-n', image])
            orders[arm] = re.findall(r'^\S+ [Tt] (_f\d+)\s*$', text, re.M)
        passed = orders['candidate'] == orders['reference']
        if not passed:
            failures.append(key)
        report[key] = dict(orders, passed=passed)
        print(key, 'passed' if passed else 'FAILED', flush=True)
        (root / 'report.json').write_text(json.dumps(report, indent=2) + '\n')

if failures:
    raise SystemExit(f"C3 mismatches: {', '.join(failures)}")
