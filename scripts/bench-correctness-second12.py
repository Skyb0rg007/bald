#!/usr/bin/env python3
"""Matched three-pair instruction controls for F1624--F1635."""
import hashlib
import gzip
import json
import os
from pathlib import Path
import re
import statistics
import subprocess
import sys
import tempfile
from correctness_elf_support import Elf

base, candidate, dest = map(Path, sys.argv[1:4])
resume = sys.argv[4:] == ['--resume']
assert not sys.argv[4:] or resume
dest.mkdir(parents=True, exist_ok=resume)
env = {**os.environ, 'BALD_CACHE': '0', 'VALGRIND_LIB': '/workspace/tooling/valgrind/usr/libexec/valgrind'}

def run(argv):
    p = subprocess.run(list(map(str, argv)), cwd=dest, capture_output=True, env=env)
    assert p.returncode == 0, (argv, p.stderr)
    return p

def obj(name, text, tool='as'):
    src = dest / (name + '.s'); src.write_text(text)
    out = dest / (name + '.o'); run(['llvm-mc', '-triple=riscv64-unknown-linux-gnu', '-filetype=obj', src, '-o', out] if tool == 'riscv64-linux-gnu-as' else [tool, src, '-o', out]); return out

elf = obj('dense', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.globl f{i}\nf{i}: ret\n' for i in range(1000)) + '.data\n' + ''.join(f'.quad f{i}\n' for i in range(1000)))
member = obj('member', '.text\n.globl archive_fn\narchive_fn: ret\n')
run(['ar', 'rcs', 'liba.a', member])
rv = obj('rv', '.option rvc\n.globl _start\n_start:\n.rept 100\ncall near\n.endr\nnear: ret\n', 'riscv64-linux-gnu-as')
lib = obj('dso', '.data\n.globl imported\nimported: .quad 1\n')
run(['ld', '-shared', lib, '-soname', 'libx.so', '-o', 'libx.so'])
use = obj('use', '.data\n.quad imported\n')
init = obj('init', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.section .init_array.{i:05d},"aw",@init_array\n.quad _start\n' for i in range(1000,0,-1)))
eh = obj('unwind', '.text\n.globl _start\n_start: ret\n' + ''.join(f'f{i}: .cfi_startproc\nret\n.cfi_endproc\n' for i in range(500)))
mixed = obj('mixed', '.text\n.globl _start\n_start: ret\n.section .rodata.x,"a"\n.quad 1\n.section .data.x,"aw"\n.quad 2\n.section .meta,"ao",@progbits,.text\n.byte 1\n.section .meta,"ao",@progbits,.rodata.x\n.byte 2\n.section .meta,"ao",@progbits,.data.x\n.byte 3\n')
cases = [
    ('elf-dense', 'ld', [elf]),
    ('gnu-shared', 'ld', [elf, '-shared']),
    ('gnu-mixed-order', 'ld', [mixed]),
    ('gnu-init', 'ld', [init]),
    ('gnu-partial', 'ld', [elf, '-r']),
    ('gnu-partial-unwind', 'ld', [eh, '-r']),
    ('gnu-unwind', 'ld', [eh, '--eh-frame-hdr']),
    ('lld-unwind', 'ld.lld', [eh, '--eh-frame-hdr']),
    ('elf-archive', 'ld', [elf, dest / 'liba.a', '-u', 'archive_fn']),
    ('lld-expressions', 'ld.lld', [elf, *[f'--defsym=alias{i}=f{i}' for i in range(1000)]]),
    ('gnu-forced-dso', 'ld', [elf, use, '--as-needed', dest / 'libx.so', '-u', 'imported']),
    ('cref', 'ld', [elf, '--cref', '--no-demangle']),
    ('riscv-incremental', 'ld', [rv, '--incremental']),
    ('riscv-plain', 'ld', [rv]),
]
for arm, binary in [('base', base), ('candidate', candidate)]:
    (dest / arm).mkdir(exist_ok=resume)
    for name in ['ld', 'ld.lld', 'x86_64-w64-mingw32-ld']:
        link = dest / arm / name
        if resume and link.is_symlink():
            assert link.resolve() == binary.resolve()
        else:
            link.symlink_to(binary.resolve())
result = {'binaries': {k: hashlib.sha256(p.read_bytes()).hexdigest() for k,p in [('base',base),('candidate',candidate)]}, 'cases': []}
if resume:
    saved = json.loads((dest / 'summary.json').read_text())
    assert saved['binaries'] == result['binaries'], 'resume binary mismatch'
    assert {r['name'] for r in saved['cases']} <= {n for n,_,_ in cases}
    for row in saved['cases']:
        for arm in ('base','candidate'):
            for pair, count in enumerate(row['Ir'][arm]):
                profile = dest / f"{row['name']}-{pair}-{arm}.callgrind"
                contents = profile.read_text() if profile.exists() else gzip.decompress(Path(str(profile)+'.gz').read_bytes()).decode()
                assert int(re.search(r'^summary: (\d+)',contents,re.M)[1]) == count > 0
        assert all(len(v)==3 for v in row['Ir'].values())
    result = saved
    completed = {r['name'] for r in result['cases']}
    moved = []
    for profile in dest.glob('*.callgrind'):
        if profile.name.rsplit('-',2)[0] not in completed:
            archive = dest / 'interrupted'; archive.mkdir(exist_ok=True)
            profile.rename(archive / profile.name); moved.append(profile.name)
    result.setdefault('resume_history',[]).append({'reason':'environment reconnect interrupted producer', 'completed':sorted(completed), 'archived_partial_profiles':moved})
for name, flavor, flags in cases:
    if any(row['name']==name for row in result['cases']):
        print('verified saved',name,flush=True)
        continue
    values = {'base': [], 'candidate': []}; hashes = {}
    for pair in range(3):
        for arm in (['base', 'candidate'] if pair % 2 == 0 else ['candidate', 'base']):
            profile = dest / f'{name}-{pair}-{arm}.callgrind'
            run(['/workspace/tooling/valgrind/usr/bin/valgrind', '--tool=callgrind', '--callgrind-out-file=' + str(profile), dest / arm / flavor, '--no-fork', '--threads=1', *flags, '-o', 'out'])
            count = int(re.search(r'^summary: (\d+)', profile.read_text(), re.M)[1]); assert count > 0
            values[arm].append(count)
            digest = hashlib.sha256((dest / 'out').read_bytes()).hexdigest()
            hashes.setdefault(arm, digest); assert hashes[arm] == digest
    if name != 'gnu-mixed-order':
        assert hashes['base'] == hashes['candidate'], (name, hashes)
    else:
        e = Elf(dest / 'out')
        assert e.section_bytes(e.sections['.meta']) == bytes([1,2,3])
    ratio = statistics.median(values['candidate']) / statistics.median(values['base'])
    row = {'name': name, 'Ir': values, 'median_ratio': ratio, 'output_sha256': hashes}
    result['cases'].append(row)
    print(name, ratio, flush=True)
    (dest / 'summary.json').write_text(json.dumps(result, indent=2) + '\n')
assert all(c['median_ratio'] < 1.01 for c in result['cases']), result
