#!/usr/bin/env python3
"""Unchanged-output instruction controls for correctness fixes F1692-F1699."""
import runpy
from pathlib import Path

def controls(root, run, cases):
    source='.globl _start\n.text\n_start:\n'+''.join(f'mov c{i}(%rip),%eax\n' for i in range(512))+'ret\n'+''.join(f'.comm c{i},8,8\n' for i in range(512))
    (root/'common.s').write_text(source)
    run(['as','common.s','-o','common.o'])
    cases['common-gc-lld']=['-flavor','gnu','--gc-sections','common.o']
    source='.globl _start\n.text\n_start:\n'+''.join(f'lea s{i}(%rip),%rax\n' for i in range(512))+'ret\n.section .rodata.str1.1,"aMS",@progbits,1\n'+''.join(f's{i}: .asciz "string-{i}"\n' for i in range(512))
    (root/'mergegc.s').write_text(source)
    run(['as','mergegc.s','-o','mergegc.o'])
    cases['merge-gc-gnu']=['--gc-sections','mergegc.o']
    cases['merge-gc-lld']=['-flavor','gnu','--gc-sections','mergegc.o']

if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
