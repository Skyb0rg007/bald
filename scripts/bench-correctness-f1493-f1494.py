#!/usr/bin/env python3
"""Matched instruction controls for late PIC field validation and Wasm imports."""
from pathlib import Path
import runpy


def affected_controls(root, run, cases):
    script = root / 'pic.ld'
    script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } unused = 0x1234; }')
    for arch in ['aarch64', 'riscv64']:
        source = root / (arch + '-pic.s')
        source.write_text('.text\n.globl _start\n_start: .long 0\n.data\n' + '.word _start - .\n' * 1024)
        run(['clang', '--target=' + arch + '-linux-gnu', '-c', source.name, '-o', arch + '-pic.o'])
        cases[arch + '-pic-script'] = ['-shared', '-Bsymbolic', '-T', script.name, arch + '-pic.o']
    source = root / 'wasm.c'
    source.write_text('int run(int x){return x+1;}')
    run(['clang', '--target=wasm32', '-O2', '-c', source.name, '-o', 'wasm.o'])
    cases['wasm-static'] = ['-flavor', 'wasm', '--no-entry', '--export=run', 'wasm.o']
    source.write_text('extern int side(int); int run(int x){return side(x)+1;}')
    run(['clang', '--target=wasm32', '-fPIC', '-O2', '-c', source.name, '-o', 'wasm-import.o'])
    cases['wasm-import-dynamic'] = ['-flavor', 'wasm', '--no-entry', '--export=run', '--unresolved-symbols=import-dynamic', 'wasm-import.o']
    source.write_text('extern int value; int *pointer=&value; int run(void){return *pointer;}')
    run(['clang', '--target=wasm32', '-fPIC', '-O2', '-c', source.name, '-o', 'wasm-data.o'])
    cases['wasm-import-data'] = ['-flavor', 'wasm', '--no-entry', '--export=run', '--unresolved-symbols=import-dynamic', 'wasm-data.o']


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](affected_controls)
