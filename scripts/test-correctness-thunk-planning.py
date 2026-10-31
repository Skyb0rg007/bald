#!/usr/bin/env python3
"""F1881/F1891/F1936/F2003: check branch destinations and script stability."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
env = dict(os.environ, BALD_CACHE='off')
def run(args):
    p = subprocess.run(list(map(str, args)), capture_output=True, env=env)
    assert p.returncode == 0, (args, p.stderr.decode())
    return p.stdout.decode()

with tempfile.TemporaryDirectory() as temp:
    root = Path(temp)
    lld = root / 'ld.lld'
    lld.symlink_to(binary)
    gnu = root / 'ld'
    gnu.symlink_to(binary)
    def obj(name, triple, source):
        src = root / (name + '.s')
        src.write_text(source)
        out = root / (name + '.o')
        run(['llvm-mc', '-triple=' + triple, '-filetype=obj', src, '-o', out])
        return out
    arm = obj('arm', 'armv4t-none-eabi', '''.syntax unified
.section .text.t,"ax",%progbits
.thumb
.globl _start
.thumb_func
_start: bl armlab
 bx lr
.section .text.a,"ax",%progbits
.arm
.globl armlab
armlab: bx lr
''')
    out = root / 'out'
    run([lld, arm, '-o', out])
    dis = run(['llvm-objdump', '-d', out])
    # The in-range untyped ARM label needs the Thumb->ARM BX thunk.
    assert 'bx\tpc' in dis, dis
    arm5 = obj('arm5', 'armv5t-none-eabi', '.arch armv5t\n' + (root / 'arm.s').read_text())
    run([lld, arm5, '-o', out])
    assert 'bx\tpc' not in run(['llvm-objdump', '-d', out])
    ppc = obj('ppc', 'powerpc64le-linux-gnu', '''.abiversion 2
.section s0,"ax",@progbits
.globl f0
.type f0,@function
f0: li 3,7
 li 0,1
 sc
.section s3,"ax",@progbits
 bl f0@notoc
 blr
.section s4,"ax",@progbits
.globl _start
_start: b f0@notoc
''')
    for address in ['0x2a839720', '0x2a839700', '0x2a839730', '0x2a839740']:
        for mode in [[], ['-pie'], ['--no-power10-stubs']]:
            run([lld, ppc, '--section-start=s0=0x27af5130', '--section-start=s3='+address, *mode, '-o', out])
    for branch in ['bl', 'b']:
        for binding in ['', '.weak missing\n']:
            a = obj('undef', 'aarch64', binding + '.globl _start\n_start: '+branch+' missing\n ret\n')
            for mode in ['-no-pie', '-pie']:
                for option in ['--unresolved-symbols=ignore-all', '--warn-unresolved-symbols']:
                    run([lld, a, '-Ttext=0x10000000', mode, option, '-o', out])
                    dis = run(['llvm-objdump', '-d', out])
                    assert 'br\tx16' not in dis, dis
                    assert ('nop' in dis if binding else '10000004' in dis), dis
    for triple, gap, body in [('aarch64', '0x10000000', 'bl _start\n ret'),
                              ('armv7-linux-gnueabi', '0x4000000', 'bl _start\n bx lr'),
                              ('powerpc64le-linux-gnu', '0x4000000', 'bl _start\n nop')]:
        a = obj('align', triple, '.section .text.01,"ax"\n.globl _start\n_start: .long 0\n.section .text.02,"ax"\n.globl far\nfar: '+body+'\n')
        script = root / 'layout.ld'
        for expression in ['ALIGN('+gap+')', 'ALIGN(0x1000000); . += '+gap]:
            script.write_text('SECTIONS { .text 0x10000 : { *(.text.01) . = '+expression+'; *(.text.02) } }')
            for linker in [lld, gnu]:
                run([linker, a, '-T', script, '-o', out])
                nm = run(['llvm-nm', out])
                expected = int(gap, 16) if expression.startswith('ALIGN('+gap+')') else 0x1000000 + int(gap, 16)
                assert f'{expected:x} T far' in nm, nm
                out.unlink()
print('All four thunk planning regressions passed')
