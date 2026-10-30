#!/usr/bin/env python3
"""Matched release instruction guards for GNU ELF correctness repairs."""
from pathlib import Path
import runpy


def controls(root, run, cases):
    (root / 'ifunc.c').write_text(
        'static long impl(long x){return x+1;} '
        'static void *res(void){return (void*)impl;} '
        'long ifn(long) __attribute__((ifunc("res"))); '
        'long lib_call(long x){return ifn(x);}')
    run(['gcc', '-O2', '-fPIC', '-fplt', '-c', 'ifunc.c', '-o', 'ifunc.o'])
    cases['ifunc-plt-symbolic'] = ['-shared', '-Bsymbolic-functions', 'ifunc.o']
    cases['ordinary-symbolic'] = ['-shared', '-Bsymbolic-functions', 'm0.o']


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
