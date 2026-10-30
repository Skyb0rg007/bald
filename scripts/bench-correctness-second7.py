#!/usr/bin/env python3
"""Matched unchanged-output instruction controls adjacent to F1523--F1529."""
from pathlib import Path
import runpy

def controls(root,run,cases):
    for arch,source in [
        ('aarch64','.text\n.globl _start\n_start: adrp x28,_GLOBAL_OFFSET_TABLE_\nldr x9,[x28,#:gotpage_lo15:gv]\nret\n.data\n.globl gv\ngv: .quad 11\n'),
        ('riscv64','.text\n.globl _start\n_start: ret\n.data\n.quad _start - .\n'),
        ('i386','.text\n.globl f\nf: leal wt@dtpoff(%eax),%eax\nret\n.section .tdata,"awT",@progbits\nwt: .long 3\n')]:
        p=root/(arch+'.s');p.write_text(source)
        run(['clang','--target='+arch+'-linux-gnu','-c',p,'-o',arch+'.o'])
        cases['second7-'+arch]=(['-m','elf_i386','-shared'] if arch=='i386' else [])+[arch+'.o']
    p=root/'types.s';p.write_text('.text\n.globl _start\n_start: ret\n'+''.join(f'.section .data.p{i},"aw",@progbits\n.quad {i}\n' for i in range(1024)))
    run(['clang','-c',p,'-o','types.o'])
    cases['second7-default-statements']=['types.o']
    (root/'claim.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .data : { *(.data*) } }')
    cases['second7-script-no-unique']=['-T','claim.ld','types.o']

if __name__=='__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
