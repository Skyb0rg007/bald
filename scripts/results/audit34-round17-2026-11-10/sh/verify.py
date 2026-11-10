#!/usr/bin/env python3
"""Real SH-4 GNU INSERT/RELRO regression matrix; source round16-env.sh first."""
import argparse
import os
from pathlib import Path
import subprocess
import tempfile

p = argparse.ArgumentParser()
p.add_argument('--bald', required=True, type=Path)
p.add_argument('--sysroot', type=Path, default=Path('/workspace/.bald-tools/cross/usr/sh4-linux-gnu'))
a = p.parse_args()
env = dict(os.environ, BALD_CACHE='0')

def run(args):
    r = subprocess.run([str(x) for x in args], env=env, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert r.returncode == 0, (args, r.returncode, r.stdout, r.stderr)
    return r.stdout

def unprotected(exe):
    headers = run(['readelf', '-lW', exe])
    row = next((l.split() for l in headers.splitlines() if l.strip().startswith('GNU_RELRO')), None)
    sections = run(['readelf', '-SW', exe])
    row2 = next(l.split() for l in sections.splitlines() if '.w' in l.split())
    at = row2.index('.w')
    addr, size = int(row2[at + 2], 16), int(row2[at + 4], 16)
    assert size == 4
    if row:
        lo = int(row[2], 16) & -4096
        hi = (int(row[2], 16) + int(row[5], 16)) & -4096
        assert not (addr < hi and addr + size > lo), (exe, hex(addr), hex(lo), hex(hi))

print('Candidate source snapshot: caller-specified exact binary; no Cargo rebuild by this harness')
print('Candidate:', a.bald.resolve())
print('Compiler:', run(['sh4-linux-gnu-gcc', '--version']).splitlines()[0])
print('Reference:', run(['sh4-linux-gnu-ld', '--version']).splitlines()[0])
print('Runtime:', run(['qemu-sh4', '--version']).splitlines()[0])
with tempfile.TemporaryDirectory(prefix='round17-sh-relro-') as tmp:
    root = Path(tmp)
    bindir = root / 'bald'
    bindir.mkdir()
    (bindir / 'ld').symlink_to(a.bald.resolve())
    main = root / 'main.c'
    main.write_text('#include <stdio.h>\n__attribute__((section(".wtab"))) volatile int wtab=1;\nint main(void){wtab+=12;printf("%d\\n",wtab);return wtab!=13;}\n')
    obj = root / 'main.o'
    run(['sh4-linux-gnu-gcc', '-O1', '-c', main, '-o', obj])
    library = root / 'library.c'
    library.write_text('__attribute__((section(".wtab"))) volatile int wtab=1;\nint check(void){wtab+=12;return wtab;}\n')
    libobj = root / 'library.o'
    run(['sh4-linux-gnu-gcc', '-O1', '-fPIC', '-c', library, '-o', libobj])
    host = root / 'host.c'
    host.write_text('#include <stdio.h>\nextern int check(void);int main(void){int n=check();printf("%d\\n",n);return n!=13;}\n')
    n = 0
    for direction in ['BEFORE', 'AFTER']:
        script = root / (direction.lower()+'.ld')
        script.write_text('SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT '+direction+' .got;\n')
        for binding in ['lazy', 'now']:
            for mode in ['static', 'pie', 'no-pie', 'shared']:
                for side, pick in [('gnu', []), ('bald', ['-B'+str(bindir)+'/'])]:
                    exe = root / (direction+'-'+binding+'-'+mode+'-'+side)
                    source = libobj if mode == 'shared' else obj
                    run(['sh4-linux-gnu-gcc', *pick, '-'+mode, source, '-Wl,-T,'+str(script), '-Wl,-z,'+binding, '-o', exe])
                    unprotected(exe)
                    if mode == 'shared':
                        caller = root / ('host-'+exe.name)
                        run(['sh4-linux-gnu-gcc', host, exe, '-o', caller])
                        image = caller
                    else:
                        image = exe
                    assert run(['qemu-sh4', '-L', a.sysroot, image]) == '13\n', image
                    n += 1
                print('PASS:', direction, binding, mode, 'GNU and bald; writable .w; runtime 13', flush=True)
    print('PASS:', n, 'real SH-4 outputs, 16 GNU/candidate mode pairs; no skips')
