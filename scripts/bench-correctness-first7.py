#!/usr/bin/env python3
"""Matched unchanged-output controls for F1516--F1522."""
from pathlib import Path
import runpy


def controls(root, run, cases):
    source = root / 'locals.s'
    source.write_text('.globl _start\n_start: ret\n' + ''.join(
        f'local{i}: nop\n.Ltemp{i}: nop\n' for i in range(4096)))
    run(['as', '-L', source.name, '-o', 'locals.o'])
    cases['locals-gnu'] = ['locals.o']
    cases['locals-lld'] = ['-flavor', 'gnu', 'locals.o']
    cases['partial-gnu'] = ['-r', 'locals.o']
    cases['partial-lld'] = ['-flavor', 'gnu', '-r', 'locals.o']
    (root / 'hidden.ld').write_text('HIDDEN(alias = 123);')
    cases['hidden-gnu'] = ['-T', 'hidden.ld', 'locals.o']
    (root / 'empty.ld').write_text('SECTIONS { .text 0x10000 : { *(.text) } .empty : { *(.missing) } }')
    cases['empty-lld'] = ['-flavor', 'gnu', '-T', 'empty.ld', 'locals.o']
    source.write_text('.globl _start\n_start: ret\n.data\n.long 1\n')
    run(['as', '--32', source.name, '-o', 'i386.o'])
    cases['i386-ordinary'] = ['-m', 'elf_i386', 'i386.o']


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
