#!/usr/bin/env python3
"""Small matched Callgrind development controls; no ranking claim."""
import hashlib
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile

base, candidate, dest = map(Path, sys.argv[1:4])
selected = set(sys.argv[4:])
dest.mkdir(parents=True, exist_ok=False)
env = {**os.environ, 'BALD_CACHE': '0'}

def run(argv):
    p = subprocess.run(list(map(str, argv)), cwd=dest, capture_output=True, env=env)
    assert p.returncode == 0, (argv, p.stderr)
    return p

def obj(name, text, tool='as'):
    src = dest / (name + '.s'); src.write_text(text)
    out = dest / (name + '.o')
    if tool == 'as':
        run([tool, src, '-o', out])
    else:
        run(['llvm-mc', '-triple', 'riscv64-linux-gnu' if tool.startswith('riscv') else 'x86_64-w64-windows-gnu', '-mattr=+relax' if tool.startswith('riscv') else '-mattr=', '-filetype=obj', src, '-o', out])
    return out

elf = obj('dense', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.globl f{i}\nf{i}: ret\n' for i in range(1000)) + '.data\n' + ''.join(f'.quad f{i}\n' for i in range(1000)))
member = obj('member', '.text\n.globl archive_fn\narchive_fn: ret\n')
run(['ar', 'rcs', 'liba.a', member])
rv = obj('rv', '.option rvc\n.globl _start\n_start:\n.rept 100\ncall near\n.endr\nnear: ret\n', 'riscv64-linux-gnu-as')
strings = obj('rvstrings', '.section .rodata.str,"aMS",@progbits,1\n' + ''.join(f'.asciz "value{i}"\n' for i in range(2000)), 'riscv64-linux-gnu-as')
pe = obj('pe', '.text\n.globl _start\n_start: ret\n.data\n' + '.quad _start\n' * 1000, 'x86_64-w64-mingw32-as')
lib = obj('dso', '.data\n.globl imported\nimported: .quad 1\n')
run(['ld', '-shared', lib, '-soname', 'libx.so', '-o', 'libx.so'])
use = obj('use', '.data\n.quad imported\n')
(dest / 'host.ld').write_text('SECTIONS { .text : { *(.text*) } .data : { *(.data*) } }')
cases = [
    ('script-shared', 'ld', [elf, '-shared', '-T', dest / 'host.ld']),
    ('elf-dense', 'ld', [elf]),
    ('elf-archive', 'ld', [elf, dest / 'liba.a', '-u', 'archive_fn', '--exclude-libs=ALL']),
    ('lld-expressions', 'ld.lld', [elf, *[f'--defsym=alias{i}=f{i}' for i in range(1000)]]),
    ('gnu-forced-dso', 'ld', [elf, use, '--as-needed', dest / 'libx.so', '-u', 'imported']),
    ('cref', 'ld', [elf, '--cref', '--no-demangle']),
    ('pe-dense', 'x86_64-w64-mingw32-ld', [pe, '-e', '_start']),
    ('riscv-incremental', 'ld', [rv, '--incremental']),
    ('riscv-relax', 'ld', [rv]),
    ('riscv-relax-merge', 'ld', [rv, strings]),
]
for arm, binary in [('base', base), ('candidate', candidate)]:
    (dest / arm).mkdir()
    for name in ['ld', 'ld.lld', 'x86_64-w64-mingw32-ld']:
        (dest / arm / name).symlink_to(binary.resolve())
result = {'binaries': {k: hashlib.sha256(p.read_bytes()).hexdigest() for k,p in [('base',base),('candidate',candidate)]}, 'cases': []}
for name, flavor, flags in cases:
    if selected and name not in selected:
        continue
    values = {'base': [], 'candidate': []}; hashes = {}
    for pair in range(3):
        for arm in (['base', 'candidate'] if pair % 2 == 0 else ['candidate', 'base']):
            profile = dest / f'{name}-{pair}-{arm}.callgrind'
            run(['valgrind', '--tool=callgrind', '--callgrind-out-file=' + str(profile), dest / arm / flavor, '--no-fork', '--threads=1', *flags, '-o', 'out'])
            count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1]); assert count > 0
            values[arm].append(count)
            digest = hashlib.sha256((dest / 'out').read_bytes()).hexdigest()
            hashes.setdefault(arm, digest); assert hashes[arm] == digest
    assert hashes['base'] == hashes['candidate'], (name, hashes)
    ratio = statistics.median(values['candidate']) / statistics.median(values['base'])
    row = {'name': name, 'Ir': values, 'median_ratio': ratio, 'output_sha256': hashes['base']}
    result['cases'].append(row)
    print(name, ratio, flush=True)
    (dest / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
assert all(c['median_ratio'] < 1.01 for c in result['cases']), result
