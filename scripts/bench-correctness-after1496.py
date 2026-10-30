#!/usr/bin/env python3
"""Matched, unchanged-output instruction controls for post-F1496 repairs."""
from pathlib import Path
import runpy

def affected_controls(root, run, cases):
    (root/'excluded.s').write_text('.text\n.globl _start\n_start: ret\n'+''.join(f'.section .excluded{i},"e",@progbits\n.byte 1\n' for i in range(256)))
    run(['as','excluded.s','-o','excluded.o'])
    cases['partial-excluded']=['-r','-S','excluded.o']
    (root/'empty.ld').write_text('SECTIONS { . = 0x10000; .text : { *(.text) } .e ALIGN(64) : { } .data : { *(.data) } }')
    cases['script-empty']=['-T','empty.ld','m0.o']
    (root/'wasm.c').write_text('extern int f(int); int (*a(void))(int){return f;} int run(int x){return f(x);}')
    run(['clang','--target=wasm32','-O1','-c','wasm.c','-o','wasm.o'])
    cases['wasm-import-address']=['-flavor','wasm','--no-entry','--allow-undefined','--export=a','--export=run','wasm.o']
    (root/'ppc.s').write_text('.abiversion 2\n.text\n.globl _start\n_start:\n'+ 'ld 3,a@l(4)\n'*512 + '.data\n.p2align 4\na: .quad 7\n')
    run(['clang','--target=powerpc64le-linux-gnu','-c','ppc.s','-o','ppc.o'])
    cases['ppc-ds']=['ppc.o']

if __name__=='__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](affected_controls)
