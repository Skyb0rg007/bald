#!/usr/bin/env python3
"""Matched optimized instruction controls for F1462--F1470.

Use the shared harness's --case option to select these affected paths and the
ordinary small/merge/archive/DSO/PE controls. Newly accepted links are checked
by test-correctness-f1462-f1470.py rather than timed against failed links.
"""
from pathlib import Path
import runpy


def affected_controls(root, run, cases):
    sframe = root / 'sframe.s'
    sframe.write_text('.text\n.globl _start\n_start: ret\n' + ''.join(
        f'.globl f{i}\n.type f{i},@function\nf{i}:\n.cfi_startproc\n'
        'push %rbp\n.cfi_def_cfa_offset 16\n.cfi_offset %rbp,-16\n'
        'mov %rsp,%rbp\n.cfi_def_cfa_register %rbp\n'
        'pop %rbp\n.cfi_def_cfa %rsp,8\nret\n.cfi_endproc\n'
        for i in range(128)))
    run(['as', '--gsframe', sframe.name, '-o', 'sframe.o'])
    cases['gnu-sframe-dense'] = ['sframe.o']
    cases['lld-sframe-dense'] = ['-flavor', 'gnu', 'sframe.o']
    for target in ['powerpc64', 'powerpc64le']:
        source = root / (target + '.s')
        source.write_text('.section .rodata.cst16,"aM",@progbits,16\n' + ''.join(
            f'c{i}: .quad {i}, {i+1}\n' for i in range(512)) +
            '.text\n.globl _start\n_start: .quad t\n.section .data.t,"aw"\nt:\n' +
            ''.join(f'.quad c{i}\n' for i in range(512)) +
            '.section .debug_x,"",@progbits\n' + ''.join(f'.quad c{i}\n' for i in range(512)))
        run(['clang', '--target=' + target + '-linux-gnu', '-c', source.name, '-o', target + '.o'])
        cases[target + '-merge-live'] = ['--gc-sections', target + '.o']
    source = root / 'insert.s'
    source.write_text('.text\n.globl _start\n_start: mov g@GOTPCREL(%rip),%rax\nret\n'
                      '.data\n.globl g\ng: .quad 1\n.section .foo,"aw"\n.quad 2\n')
    run(['as', source.name, '-o', 'insert.o'])
    script = root / 'insert-present.ld'
    script.write_text('SECTIONS { .foo : { *(.foo) } } INSERT AFTER .got;')
    cases['lld-present-insert'] = ['-flavor', 'gnu', '-shared', '-T', script.name, 'insert.o']
    script = root / 'searched.ld'
    run(['ld', '-shared', '-soname', 'libprovider.so', 'provider.o', '-o', 'libprovider.so'])
    script.write_text('INPUT(libprovider.so)')
    cases['lld-script-dso'] = ['-flavor', 'gnu', '-shared', 'caller.o', '-L.', script.name]


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](affected_controls)
