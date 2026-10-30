#!/usr/bin/env python3
"""Unchanged-output instruction controls for F1553--F1559."""
from pathlib import Path
import runpy

def controls(root, run, cases):
    (root/'globals.s').write_text('.globl _start\n_start: ret\n' + ''.join(
        f'.globl dense{i}\ndense{i}: ret\n' for i in range(4096)))
    run(['as','globals.s','-o','globals.o'])
    cases['globals-gnu'] = ['globals.o']
    cases['gc-gnu'] = ['--gc-sections', *[f'm{i}.o' for i in range(32)]]
    cases['symbolsrec-gnu'] = ['--oformat', 'symbolsrec', 'm0.o']
    (root/'debug-import.s').write_text('.globl _start\n_start: call p0@PLT; ret\n.section .debug_info,""\n.rept 4096\n.quad p0\n.endr\n')
    run(['as','debug-import.s','-o','debug-import.o'])
    cases['debug-import-lld'] = ['-flavor', 'gnu', 'debug-import.o', 'libprovider.so']
    cases['raw-gnu'] = ['--oformat', 'binary', 'm0.o']
    cases['audit-gnu'] = ['-shared', '--audit=a:b', '--depaudit=c:d', 'm0.o']
    (root/'stabs.s').write_text('.stabs "live.s",100,0,0,0\n.globl _start\n_start: ret\n.stabs "_start:F1",36,0,0,_start\n.stabs "",36,0,0,1\n')
    run(['as','stabs.s','-o','stabs.o'])
    cases['stabs-live-gnu'] = ['--gc-sections', 'stabs.o']

if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
