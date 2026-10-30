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

    for hashed in [False,True]:
        path=root/('parallel-hashed.s' if hashed else 'parallel.s')
        prefix=''.join(f'.section .custom{i},"a",@progbits\n.byte 0\n' for i in range(40)) if hashed else ''
        path.write_text('.text\n.globl _start\n_start: ret\n'+prefix+''.join(f'.section .data.p{i},"aw",@progbits\n.quad {i}\n' for i in range(8192)))
        run(['clang','-c',path,'-o',path.with_suffix('.o')])
        cases['second7-default-parallel'+('-hashed' if hashed else '')]=[path.with_suffix('.o').name]

    for name, source in [
        ('weak-lib','.data\n.weak counter\n.type counter,@object\n.size counter,8\ncounter: .quad 5\n'),
        ('common','.comm counter,8,8\n'),
        ('direct','.text\n.globl _start\n_start: mov counter(%rip),%edi; ret\n')]:
        path=root/(name+'.s');path.write_text(source)
        run(['clang','-c',path,'-o',name+'.o'])
    run(['ld','-shared','weak-lib.o','-o','libweak.so'])
    cases['second7-common-direct-copy']=['direct.o','libweak.so','common.o']
    cases['second7-common-direct-copy-gc']=['--gc-sections','direct.o','libweak.so','common.o']
    filler=root/'common-filler.s'
    filler.write_text(''.join(f'.section .data.p{i},"aw",@progbits\n.quad {i}\n' for i in range(8192)))
    run(['clang','-c',filler,'-o','common-filler.o'])
    cases['second7-common-sparse-references']=['direct.o','libweak.so','common.o','common-filler.o']

    for name,source in [
        ('needed-lib','.text\n.globl use3\n.type use3,@function\nuse3: ret\n.data\n.quad s1\n'),
        ('early','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1: .quad 41\n'),
        ('later','.data\n.globl s0\ns0: .quad 5\n'),
        ('need-main','.text\n.globl _start\n_start: call use3; mov s0(%rip),%eax; ret\n'),
        ('unused-main','.text\n.globl _start\n_start: mov s0(%rip),%eax; ret\n')]:
        path=root/(name+'.s');path.write_text(source);run(['clang','-c',path,'-o',name+'.o'])
    run(['ld','-shared','needed-lib.o','-o','libneeded.so'])
    for name in ['early','later']:run(['ar','rcs',name+'.a',name+'.o'])
    for name in ['need','unused']:
        cases['second7-'+name+'-dso-archive']=[name+'-main.o','--as-needed','libneeded.so','--no-as-needed','early.a','later.a']

if __name__=='__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
