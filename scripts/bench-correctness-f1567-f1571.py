#!/usr/bin/env python3
"""Unchanged-output instruction guards for F1567--F1571."""
from pathlib import Path
import runpy


def controls(root, run, cases):
    def obj(name, source, target):
        (root / (name + '.s')).write_text(source)
        run(['clang', '--target=' + target, '-c', name + '.s', '-o', name + '.o'])
        return name + '.o'
    arm = obj('arm-typed', '.syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start:\n' +
              'bl target\n' * 2048 + '.thumb_func\ntarget: bx lr\n', 'armv7a-linux-gnueabihf')
    cases['arm-typed-branches'] = ['-m', 'armelf_linux_eabi', arm]
    tls = obj('tls-keep', '.globl f\nf:\n' +
              '.inst 0x90000000\n.reloc .-4, R_AARCH64_TLSGD_ADR_PAGE21, tv\n.inst 0x91000000\n.reloc .-4, R_AARCH64_TLSGD_ADD_LO12_NC, tv\n.inst 0x94000000\n.reloc .-4, R_AARCH64_CALL26, __tls_get_addr\nnop\n' * 512 +
              'ret\n.section .tdata,"awT",@progbits\ntv: .word 5\n', 'aarch64-linux-gnu')
    cases['aarch64-retained-tls-shared'] = ['-shared', '--emit-relocs', tls]
    (root / 'unclaimed.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(.data*) } .rela.dyn : { *(.rela*) } }')
    data = obj('data-pool', '.globl _start\n_start: ret\n.data\n' + '.quad _start\n' * 2048, 'x86_64-linux-gnu')
    cases['script-unclaimed-relocations'] = ['-pie', '--no-dynamic-linker', '-z', 'notext', '-T', 'unclaimed.ld', data]
    cases['icf-merge-O1'] = ['-flavor', 'gnu', '--icf=all', '-O1', *[f'm{i}.o' for i in range(32)]]


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
