#!/usr/bin/env python3
"""Executable regressions for F1796–F1802. Usage: script BALD."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory(prefix='bald-f1796-') as directory:
    root = Path(directory)
    env = dict(os.environ, BALD_CACHE='off')
    for mode in ['ld', 'ld.lld']:
        (root / mode).symlink_to(binary)
    def run(*args):
        result = sp.run(list(map(str, args)), cwd=root, env=env, capture_output=True, timeout=30)
        if result.returncode:
            raise RuntimeError((args, result.stdout.decode(), result.stderr.decode()))
        return result
    def write(name, text):
        (root / name).write_text(text)
    def asm(name, text):
        write(name+'.s', text)
        run('as', name+'.s', '-o', name+'.o')
    def link(mode, output, *args):
        extra = ['--wrap=unused1', '--wrap=unused2', '--wrap=unused3'] if mode == 'ld.lld' and '--wrap=f0' in args else []
        run(root / mode, '--no-fork', '--threads=1', *args, *extra, '-o', output)
    def status(name, expected):
        result = sp.run([str(root/name)], cwd=root, env=env, timeout=10)
        assert result.returncode == expected, (name, result.returncode, expected)
    asm('m', '.text\n.globl _start\n_start: call __real_f0\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
    asm('a', '.text\n.globl f0\nf0: mov $24,%eax\nret\n')
    asm('b', '.text\n.globl f0\nf0: mov $33,%eax\nret\n')
    run('ar', 'rcs', 'liba.a', 'a.o')
    link('ld.lld', 'late', 'm.o', 'liba.a', 'b.o', '--wrap=f0')
    status('late', 33)
    link('ld.lld', 'only', 'm.o', 'liba.a', '--wrap=f0')
    status('only', 24)
    asm('shared', '.text\n.globl f0\nf0: mov $10,%eax\nret\n')
    run('ld', '-shared', 'shared.o', '-o', 'liblater.so')
    link('ld.lld', 'dso', 'm.o', 'liba.a', 'liblater.so', '--wrap=f0', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', str(root))
    status('dso', 10)
    asm('versioned', '.text\n.globl impl\nimpl: mov $37,%eax\nret\n.symver impl,f0@@V\n')
    run('ar', 'rcs', 'libversioned.a', 'versioned.o')
    # Guard termination only: default-version wrapping has a separate baseline
    # alias defect. Some revisions link unusable output; others diagnose it.
    versioned = sp.run([str(root/'ld.lld'), '--no-fork', '--threads=1',
        'm.o', 'libversioned.a', '--wrap=f0', '-o', 'versioned'],
        cwd=root, env=env, capture_output=True, timeout=30)
    assert versioned.returncode == 0 or (versioned.returncode == 1 and
        b'undefined symbol: __real_f0' in versioned.stderr), versioned.stderr
    print('F1796 passed')
    asm('entry', '.text\n.globl _start\n_start: call alias\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
    asm('wrapper', '.text\n.globl __wrap_f0\n__wrap_f0: mov $__real_f0,%eax\ntest %eax,%eax\njz 1f\ncall __real_f0\nadd $100,%eax\nret\n1: mov $99,%eax\nret\n.weak __real_f0\n')
    run('ar', 'rcs', 'libwrap.a', 'wrapper.o')
    write('alias.ld', 'alias = f0;')
    for option in ['--defsym=alias=f0', 'alias.ld']:
        link('ld.lld', 'alias', 'entry.o', 'libwrap.a' if option == 'alias.ld' else 'wrapper.o', 'liba.a', '--wrap=f0', option)
        status('alias', 124)
    asm('batch', '.text\n.globl _start\n_start: call f0\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
    link('ld.lld', 'batch', 'batch.o', 'libwrap.a', 'liblater.so', '--wrap=f0', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', '-rpath', str(root))
    status('batch', 110)
    print('F1798 passed')
    asm('meta', '.section .data.x,"aw",@progbits\n.quad 0\n.section .rodata.y,"a",@progbits\n.quad 0\n.text\n.globl _start\n_start: ret\n.section .meta,"ao",@progbits,.data.x\n.byte 1\n.section .meta,"ao",@progbits,.rodata.y\n.byte 2\n.section .meta,"ao",@progbits,.text\n.byte 3\n')
    for mode in ['ld', 'ld.lld']:
        link(mode, 'metadata', 'meta.o')
        if mode == 'ld.lld':
            headers = run('readelf', '-SW', 'metadata').stdout.decode()
            targets = [line.split(']')[1].split()[0] for line in headers.splitlines() if any(' '+name+' ' in line for name in ['.data','.rodata','.text'])]
            expected = ''.join({'.data':'01','.rodata':'02','.text':'03'}[name] for name in targets)
            assert expected in run('readelf', '-x', '.meta', 'metadata').stdout.decode()
        header = run('readelf', '-SW', 'metadata').stdout.decode()
        row = next(line for line in header.splitlines() if ' .meta ' in line)
        assert 'L' in row.split()[-4], row
        assert int(row.split()[-3]) > 0, row
        if mode == 'ld':
            run('ld', 'meta.o', '-o', 'reference')
            reference = run('readelf', '-SW', 'reference').stdout.decode()
            refrow = next(line for line in reference.splitlines() if ' .meta ' in line)
            def linked_name(headers, row):
                index = int(row.split()[-3])
                return next(line.split(']')[1].split()[0] for line in headers.splitlines() if line.strip().startswith('['+str(index)+']') or line.strip().startswith('[ '+str(index)+']'))
            assert linked_name(header, row) == linked_name(reference, refrow)
    pointer_program = """
.text
.globl _start
_start:
lea __start_metas(%rip),%rdi
lea __stop_metas(%rip),%rax
sub %rdi,%rax
cmp $24,%rax
jne fail
lea rv(%rip),%rax
cmp %rax,(%rdi)
jne fail
lea dv(%rip),%rax
cmp %rax,8(%rdi)
jne fail
lea bv(%rip),%rax
cmp %rax,16(%rdi)
jne fail
xor %edi,%edi
jmp done
fail: mov $1,%edi
done: mov $60,%eax
syscall
.section .data.dv,"aw",@progbits
.globl dv
dv: .quad 0
.section .rodata.rv,"a",@progbits
.globl rv
rv: .quad 0
.section .bss.bv,"aw",@nobits
.globl bv
bv: .zero 8
.section .data.self,"awo",@progbits,.data.dv
.p2align 3
.quad dv
.section metas,"awo",@progbits,.data.dv
.p2align 3
.quad dv
.section metas,"awo",@progbits,.rodata.rv
.p2align ROALIGN
.quad rv
.section metas,"awo",@progbits,.bss.bv
.p2align 3
.quad bv
"""
    for roalign in ['3', '4']:
        asm('pointers', pointer_program.replace('ROALIGN', roalign))
        for packed in [[], ['--pack-dyn-relocs=relr']]:
            link('ld.lld', 'pointers', 'pointers.o', '-pie', '--dynamic-linker=/lib64/ld-linux-x86-64.so.2', *packed)
            status('pointers', 0)
            headers = run('readelf', '-SW', 'pointers').stdout.decode()
            row = next(line for line in headers.splitlines() if ' .data ' in line)
            index = int(row.split('[')[1].split(']')[0])
            assert 'L' in row.split()[-4] and int(row.split()[-3]) == index, row
    print('F1799/F1800 passed')
    asm('bb', '.section .text.a,"ax"\n.globl _start\n_start: nop\n.byte 0xe9\n.long next - . - 4\n.section .text.b,"ax"\n.p2align 4\nnext: mov $60,%eax\nxor %edi,%edi\nsyscall\n')
    link('ld.lld', 'blocks', 'bb.o', '--optimize-bb-jumps')
    status('blocks', 0)
    print('F1801 passed')
    asm('order', '.globl _start\n_start: ret\n.section .text.unlikely.f,"ax"\nf: nop\n.section .text.hot.h,"ax"\nh: int3\n.section .foo,"aw"\n.quad 1\n.data\n.quad 2\n')
    write('insert.ld', 'SECTIONS { .foo : { *(.foo) } } INSERT AFTER .data;')
    link('ld', 'order', 'order.o', '-T', 'insert.ld')
    symbols = run('nm', '-n', 'order').stdout.decode().splitlines()
    names = [line.split()[-1] for line in symbols if line.split()[-1] in ['f','h','_start']]
    assert names == ['f','h','_start'], names
    print('F1802 passed')
    write('l.c', 'int d1[1]={17}; extern int d2[] __attribute__((weak)); int rep(void){return d2?d2[0]:-1;}')
    write('main.c', 'extern int d1[],d2[]; int rep(void); int main(void){return d1[0]==17 && d2[0]==17 && rep()==17 ? 0:1;}')
    run('cc', '-shared', '-fPIC', 'l.c', '-o', 'libl.so')
    run('cc', '-c', '-fPIE', 'main.c', '-o', 'main.o')
    write('s.lds', 'd2 = d1;')
    for mode in ['ld', 'ld.lld']:
        driver = root / ('driver-'+mode)
        driver.mkdir()
        (driver/'ld').symlink_to(root/mode)
        # argv[0] selects the linker frontend.
        (driver/'ld.lld').symlink_to(binary)
        args = ['-fuse-ld=lld'] if mode == 'ld.lld' else []
        run('cc', '-B'+str(driver)+'/', *args, '-pie', 'main.o', 's.lds', '-L.', '-ll', '-Wl,-rpath,'+str(root), '-o', 'copy')
        status('copy', 0)
        row = next(line for line in run('readelf','--dyn-syms','-W','copy').stdout.decode().splitlines() if line.endswith(' d2'))
        assert 'ABS' not in row, row
    write('fn.c', 'int g(void){return 31;} extern int h(void) __attribute__((weak)); int rep(void){return h?h():-1;}')
    write('fnmain.c', 'int g(void),h(void),rep(void); int main(void){return g()==31 && h()==31 && rep()==31 ? 0:1;}')
    run('cc', '-shared', '-fPIC', 'fn.c', '-o', 'libfn.so')
    write('fn.lds', 'h = g;')
    run('cc', '-B'+str(root/'driver-ld')+'/', '-pie', 'fnmain.c', 'fn.lds', '-L.', '-lfn', '-Wl,-rpath,'+str(root), '-o', 'fn')
    status('fn', 0)
    print('F1797 passed')
