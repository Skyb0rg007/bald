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

base, candidate, dest = map(Path, sys.argv[1:])
dest.mkdir(parents=True, exist_ok=False)
env = {**os.environ, 'BALD_CACHE': '0'}

def run(argv):
    p = subprocess.run(list(map(str, argv)), cwd=dest, capture_output=True, env=env)
    assert p.returncode == 0, (argv, p.stderr)
    return p

def obj(name, text, tool='as'):
    src = dest / (name + '.s'); src.write_text(text)
    out = dest / (name + '.o'); run([tool, src, '-o', out]); return out

elf = obj('dense', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.globl f{i}\nf{i}: ret\n' for i in range(1000)) + '.data\n' + ''.join(f'.quad f{i}\n' for i in range(1000)))
member = obj('member', '.text\n.globl archive_fn\narchive_fn: ret\n')
run(['ar', 'rcs', 'liba.a', member])
lib = obj('dso', '.data\n.globl imported\nimported: .quad 1\n')
run(['ld', '-shared', lib, '-soname', 'libx.so', '-o', 'libx.so'])
use = obj('use', '.data\n.quad imported\n')
(dest / 'overwrite.ld').write_text('OVERWRITE_SECTIONS { .data : { *(.data) } }')
(dest / 'layout.ld').write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) } .bss : { *(.bss) } }')
(dest / 'memory.ld').write_text('MEMORY { R (rwx) : ORIGIN = 0x400000, LENGTH = 0x100000 } SECTIONS { .text : { *(.text) } > R AT> R .data : { *(.data) } > R AT> R .bss : { *(.bss) } > R }')
cases = [
    ('elf-dense', 'ld', [elf]),
    ('elf-archive', 'ld', [elf, dest / 'liba.a', '-u', 'archive_fn']),
    ('lld-expressions', 'ld.lld', [elf, *[f'--defsym=alias{i}=f{i}' for i in range(1000)]]),
    ('gnu-forced-dso', 'ld', [elf, use, '--as-needed', dest / 'libx.so', '-u', 'imported']),
    ('cref', 'ld', [elf, '--cref', '--no-demangle']),
    ('lld-unique', 'ld.lld', [elf, '--unique']),
    ('lld-script', 'ld.lld', [elf, '-T', dest/'layout.ld']),
    ('lld-overwrite-repair', 'ld.lld', [elf, '-T', dest/'overwrite.ld']),
    ('lld-memory', 'ld.lld', [elf, '-T', dest/'memory.ld']),
    ('lld-arithmetic', 'ld.lld', [elf, *[f'--defsym=value{i}=ALIGN(f{i}+8,8)' for i in range(1000)]]),
]
for arm, binary in [('base', base), ('candidate', candidate)]:
    (dest / arm).mkdir()
    for name in ['ld', 'ld.lld', 'x86_64-w64-mingw32-ld']:
        (dest / arm / name).symlink_to(binary.resolve())
result = {'binaries': {k: hashlib.sha256(p.read_bytes()).hexdigest() for k,p in [('base',base),('candidate',candidate)]}, 'cases': []}
for name, flavor, flags in cases:
    values = {'base': [], 'candidate': []}; hashes = {}
    for pair in range(3):
        for arm in (['base', 'candidate'] if pair % 2 == 0 else ['candidate', 'base']):
            profile = dest / f'{name}-{pair}-{arm}.callgrind'
            run(['valgrind', '--tool=callgrind', '--callgrind-out-file=' + str(profile), dest / arm / flavor, '--no-fork', '--threads=1', *flags, '-o', 'out'])
            count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1]); assert count > 0
            values[arm].append(count)
            digest = hashlib.sha256((dest / 'out').read_bytes()).hexdigest()
            hashes.setdefault(arm, digest); assert hashes[arm] == digest
    if name != 'lld-overwrite-repair':
        assert hashes['base'] == hashes['candidate'], (name, hashes)
    ratio = statistics.median(values['candidate']) / statistics.median(values['base'])
    row = {'name': name, 'Ir': values, 'median_ratio': ratio, 'output_sha256': hashes, 'expected_output_change': name == 'lld-overwrite-repair'}
    result['cases'].append(row)
    print(name, ratio, flush=True)
    (dest / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
assert all(c['median_ratio'] < 1.01 for c in result['cases']), result
