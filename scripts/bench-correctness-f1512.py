#!/usr/bin/env python3
"""Matched unchanged-output controls around GNU script relocation discovery."""
from pathlib import Path
import runpy
import struct
from correctness_completion_support import elf


def controls(root, run, cases):
    source = root / 'script-relocs.s'
    source.write_text('.text\n.globl _start\n_start: ret\n' + ''.join(
        f'.section .data.part{i},"aw",@progbits\n.balign 8\n.quad _start\n'
        for i in range(1024)))
    run(['clang', '-c', source.name, '-o', 'script-relocs.o'])
    for name, extra in [('pool', ''), ('unmatched', '.unused : { *(.rela.absent) }')]:
        script = root / (name + '.ld')
        script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } '
                          '.data : { *(.data*) } ' + extra +
                          ' .rela.dyn : { *(.rela*) } }')
        cases['script-relocation-' + name] = [
            '-pie', '--no-dynamic-linker', '-z', 'notext', '-T', script.name, 'script-relocs.o']

    auth = root / 'auth-control.s'
    auth.write_text('.text\n.globl _start\n_start: ret\ntarget: ret\n.data\n.p2align 3\n' +
                    '.quad 0xf123456711223344\n.reloc .-8,R_AARCH64_ABS64,target+5\n' * 1024)
    run(['clang', '--target=aarch64-linux-gnu', '-c', auth.name, '-o', 'auth-control.o'])
    obj = root / 'auth-control.o'
    parsed = elf(obj)
    data = bytearray(obj.read_bytes())
    for row, _ in parsed['sections'].values():
        if row[1] == 4:
            for at in range(row[4], row[4] + row[5], 24):
                info = struct.unpack_from('<Q', data, at + 8)[0]
                struct.pack_into('<Q', data, at + 8, (info & ~0xffffffff) | 580)
    obj.write_bytes(data)
    cases['aarch64-auth-dense'] = ['-shared', 'auth-control.o']


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
