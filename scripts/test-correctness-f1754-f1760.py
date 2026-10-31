#!/usr/bin/env python3
"""Regression checks for correctness backlog F1754–F1760."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as directory:
    work = Path(directory)
    for mode in ('ld', 'ld.lld'):
        (work / mode).symlink_to(binary)
    def run(*args, ok=True):
        p = subprocess.run([str(a) for a in args], cwd=work, capture_output=True, timeout=60,
                           env={**os.environ, 'BALD_CACHE': 'off'})
        assert (p.returncode == 0) == ok, (args, p.returncode, p.stderr.decode())
        return p.stdout.decode()
    def asm(name, text, bits=64):
        (work / (name + '.s')).write_text(text)
        run('as', '--' + str(bits), name + '.s', '-o', name + '.o')
    def link(mode, *args, ok=True):
        return run(work / mode, *args, '-o', 'out', ok=ok)
    asm('entry', '.text\n.globl _start\n_start: ret\n')
    for flag in ('--fix-cortex-a8', '--fix-cortex-a53-843419'):
        link('ld.lld', '-r', flag, 'entry.o')
        link('ld.lld', flag, 'entry.o', ok=False)
    for kind, width, padding in [('byte', 8, 300), ('short', 16, 70000)]:
        asm('pad', '.data\n.zero ' + str(padding) + '\n', 32)
        for expr in ('.Ly+1', '.Ly - .'):
            asm('ref', '.data\n.Ly: .byte 2\n.text\n.' + kind + ' ' + expr + '\n', 32)
            link('ld.lld', '-m', 'elf_i386', '-r', 'pad.o', 'ref.o', ok=False)
            link('ld', '-m', 'elf_i386', '-r', 'pad.o', 'ref.o')
    asm('dead', '.text\n.globl _start\n_start: ret\n.section .text.dead,"ax"\nlea .Ls(%rip),%rax\nret\n.section .rodata.str1.1,"aMS",@progbits,1\n.Ls: .string "unused-string"\n.section .rodata.cst8,"aM",@progbits,8\n.quad 123\n')
    for mode in ('ld', 'ld.lld'):
        link(mode, '-r', '--gc-sections', '-e', '_start', 'dead.o')
        assert '.rodata' not in run('readelf', '-SW', 'out')
    asm('live', '.text\n.globl _start\n_start: lea .Ls(%rip),%rax\nret\n.section .rodata.str1.1,"aMS",@progbits,1\n.Ls: .string "live-string"\n')
    for mode in ('ld', 'ld.lld'):
        link(mode, '-r', '--gc-sections', '-e', '_start', 'live.o')
        assert 'live-string' in run('readelf', '-p', '.rodata.str1.1', 'out')
    asm('unique', '.section .text.hot,"ax"\nret\n.section .rodata.k,"a"\n.byte 1\n')
    link('ld', '-r', '--unique', 'unique.o', 'unique.o')
    assert run('readelf', '-SW', 'out').count('.text.hot') == 2
    link('ld', '-r', '--orphan-handling=error', 'unique.o', ok=False)
    link('ld', '-r', '--orphan-handling=discard', 'unique.o')
    assert '.text.hot' not in run('readelf', '-SW', 'out')
    for n in (1, 2):
        asm('k'+str(n), '.text\n.globl f'+str(n)+'\nf'+str(n)+': lea .Lk(%rip),%rax\nret\n.section .gnu.linkonce.r.k,"a"\n.Lk: .quad '+str(n)+'\n')
    for flags in (['-r'], ['-e', 'f1']):
        link('ld.lld', *flags, 'k1.o', 'k2.o')
        assert '02000000' in run('readelf', '-x', '.gnu.linkonce.r.k', 'out')
    (work/'lib.c').write_text('int d1[1]={45}; int lk(void){return 0;}\n')
    (work/'ac.c').write_text('int altd[2]={77}; int d1[2];\n')
    (work/'m.c').write_text('extern int d1[] __attribute__((weak)); int lk(void); int main(void){return (d1 && d1[0]==77) ? lk() : 1;}\n')
    (work/'q.lds').write_text('PROVIDE(d1 = altd);\n')
    run('gcc', '-fPIC', '-shared', 'lib.c', '-o', 'libl.so')
    run('gcc', '-c', '-fPIE', '-fcommon', 'ac.c', 'm.c')
    for objects in (['m.o', 'ac.o', '-ll'], ['m.o', '-ll', 'ac.o']):
        run('gcc', '-B'+str(work)+'/', '-pie', *objects, '-L.', '-Wl,-rpath,'+str(work), 'q.lds', '-o', 'exe')
        run(work/'exe')
    for n in (1, 2):
        (work/'rv.s').write_text('.attribute arch, "rv64i2p1"\n.attribute 16, '+str(n)+'\n.text\n.globl g'+str(n)+'\ng'+str(n)+': ret\n')
        run('llvm-mc', '--triple=riscv64', '--filetype=obj', 'rv.s', '-o', 'rv'+str(n)+'.o')
    for flags in (['-r'], ['-e', 'g1']):
        link('ld.lld', *flags, 'rv1.o', 'rv2.o')
        assert 'Tag_RISCV_x3' not in run('readelf', '-A', 'out')
print('F1754–F1760 passed')
