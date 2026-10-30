#!/usr/bin/env python3
"""Three alternating release Callgrind pairs on unchanged linker routes."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import statistics
import subprocess

p = argparse.ArgumentParser()
p.add_argument('--base', type=Path, required=True)
p.add_argument('--candidate', type=Path, required=True)
p.add_argument('--root', type=Path, required=True)
p.add_argument('--output', type=Path, required=True)
a = p.parse_args()
a.root.mkdir(parents=True, exist_ok=True)
env = {**os.environ, 'BALD_CACHE': '0', 'RAYON_NUM_THREADS': '1',
       'VALGRIND_LIB': '/workspace/tooling/valgrind/usr/libexec/valgrind'}
vg = '/workspace/tooling/valgrind/usr/bin/valgrind'

def run(argv):
    result = subprocess.run(list(map(str, argv)), cwd=a.root, env=env, capture_output=True)
    if result.returncode:
        raise RuntimeError((argv, result.returncode, result.stderr.decode(errors='replace')))
    return result

def obj(name, source, target='x86_64-linux-gnu'):
    (a.root / (name + '.s')).write_text(source)
    run(['clang', '--target=' + target, '-c', name + '.s', '-o', name + '.o'])
    return name + '.o'

x = obj('dense', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.globl f{i}\nf{i}: call f{(i+1)%1000}\nret\n' for i in range(1000)) + '.data\n' + ''.join(f'.quad f{i}\n' for i in range(1000)))
y = obj('arm', '.text\n.globl _start\n_start: ret\n' + ''.join(f'.globl f{i}\nf{i}: bl f{(i+1)%500}\nret\n' for i in range(500)), 'aarch64-linux-gnu')
tls = obj('tls', '.text\n.globl _start\n_start:\n' + 'adrp x6, :gottprel:v\nldr x6, [x6, #:gottprel_lo12:v]\n' * 200 + 'ret\n.section .tbss,"awT",@nobits\nv: .space 16\n', 'aarch64-linux-gnu')
relro = obj('relro', '.section .data.rel.ro,"aw"\n' + '.quad f0\n' * 200)
small = obj('small', '.text\n.globl _start\n_start: ret\n.data\n.quad 1\n')
classobj = obj('class', '.text\n.globl _start\n_start: ret\n.section .a1,"a"\n.zero 30\n')
pe = obj('pe', '.text\n.globl main\nmain: ret\n', 'x86_64-pc-windows-msvc')
(a.root / 'dense.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text*) } .data : { *(.data*) } ' + ' '.join(f'sym_{i} = {i}+SIZEOF(.text);' for i in range(300)) + ' }')
(a.root / 'empty.ld').write_text('SECTIONS { . = 0x400000; .text : { *(.text*) } ' + ' '.join(f'.empty{i} : {{ *(.nothing{i}) }} align_{i} = ALIGNOF(.empty{i});' for i in range(100)) + ' .data : { *(.data*) } }')
(a.root / 'lma.ld').write_text('MEMORY { rom (rx) : ORIGIN = 0x1000, LENGTH = 64K ram (rw) : ORIGIN = 0x20000, LENGTH = 64K } SECTIONS { .text : { *(.text) } > rom .data : { *(.data) } > ram AT> rom }')
(a.root / 'class.ld').write_text('MEMORY { m1 : ORIGIN = 0x400000, LENGTH = 0x100 m2 : ORIGIN = 0x500000, LENGTH = 0x100 } SECTIONS { CLASS(c) { *(.a*) } .text : { *(.text) } > m2 .o1 : { CLASS(c) } > m1 .o2 : { CLASS(c) } > m2 }')
(a.root / 'relro.ld').write_text('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text*) } . = DATA_SEGMENT_ALIGN(0x1000,0x1000); .data.rel.ro : { *(.data.rel.ro) } . = DATA_SEGMENT_RELRO_END(0,.); .data : { *(.data*) } . = DATA_SEGMENT_END(.); }')
cases = [('gnu-relro-script', 'ld', [x, relro, '-T', 'relro.ld', '-z', 'relro', '-z', 'max-page-size=0x1000']), ('gnu-dense', 'ld', [x]), ('lld-dense', 'ld.lld', [x]),
         ('gnu-aarch64', 'ld', [y]), ('lld-aarch64', 'ld.lld', [y]),
         ('gnu-tls-static', 'ld', [tls]), ('lld-tls-static', 'ld.lld', [tls]),
         ('gnu-tls-shared', 'ld', ['-shared', tls]), ('lld-tls-shared', 'ld.lld', ['-shared', tls]),
         ('gnu-dense-script', 'ld', [x, '-T', 'dense.ld']),
         ('gnu-empty-script', 'ld', [small, '-T', 'empty.ld']),
         ('lld-lma-pair-change', 'ld.lld', [small, '-T', 'lma.ld']),
         ('lld-class-no-spill', 'ld.lld', [classobj, '-T', 'class.ld']),
         ('pe-options', 'lld-link', [pe, '/entry:main', '/subsystem:console', '/out:out'])]
cases.sort(key=lambda case: 0 if case[0] == 'lld-class-no-spill' else 1 if case[0] == 'gnu-empty-script' else 2)
report = {'binaries': {arm: hashlib.sha256(path.read_bytes()).hexdigest() for arm, path in [('base', a.base), ('candidate', a.candidate)]}, 'cases': []}
for name, flavor, flags in cases:
    counts = {'base': [], 'candidate': []}
    digest = None
    for repeat in range(3):
        for arm in (['base', 'candidate'] if repeat % 2 == 0 else ['candidate', 'base']):
            path = (a.base if arm == 'base' else a.candidate).resolve()
            link = a.root / flavor
            link.unlink(missing_ok=True)
            link.symlink_to(path)
            profile = a.root / f'{name}-{repeat}-{arm}.callgrind'
            opts = ['--no-fork', '--threads=1'] if flavor == 'lld-link' else ['--no-fork', '--threads=1', '--build-id=none', '-o', 'out']
            run([vg, '--quiet', '--tool=callgrind', '--callgrind-out-file=' + str(profile), link, *opts, *flags])
            count = next(int(line.split()[1]) for line in profile.read_text().splitlines() if line.startswith('summary:'))
            assert count > 0
            counts[arm].append(count)
            current = hashlib.sha256((a.root / 'out').read_bytes()).hexdigest()
            if digest is None: digest = current
            assert current == digest, (name, arm, 'output changed')
    ratio = statistics.median(counts['candidate']) / statistics.median(counts['base'])
    row = {'name': name, 'Ir': counts, 'median_ratio': ratio, 'output_sha256': digest, 'pass': ratio < 1.01}
    report['cases'].append(row)
    a.output.write_text(json.dumps(report, indent=2) + '\n')
    print(name, ratio, flush=True)
    assert row['pass'], f'strict 1% instruction gate failed: {name}'
assert all(row['pass'] for row in report['cases']), 'strict 1% instruction gate failed'
