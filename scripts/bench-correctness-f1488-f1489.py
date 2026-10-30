#!/usr/bin/env python3
"""Matched release instruction controls for F1488 and F1489.

Reuse the established one-worker, cache-off Callgrind harness. New firmware
successes and removed diagnostics are regression tests, not timing controls.
"""
from pathlib import Path
import runpy


def affected_controls(root, run, cases):
    source = root / 'frames.s'
    source.write_text('.section .text.start,"ax"\n.globl _start\n_start:\n'
                      '.cfi_startproc\nret\n.cfi_endproc\n' + ''.join(
        f'.section .text.f{i},"ax"\nf{i}:\n.cfi_startproc\nret\n.cfi_endproc\n'
        for i in range(512)))
    run(['as', source.name, '-o', 'frames.o'])
    script = root / 'frames.ld'
    script.write_text('ENTRY(_start) SECTIONS { . = 0x10000; '
                      '.text : { *(.text*) } .eh_frame : { KEEP(*(.eh_frame)) } }')
    cases['gnu-kept-script-frames'] = ['--gc-sections', '-T', script.name, 'frames.o']
    cases['gnu-default-frames'] = ['--gc-sections', 'frames.o']
    cases['lld-script-frames'] = ['-flavor', 'gnu', '--gc-sections', '-T', script.name, 'frames.o']
    cases['gnu-script-no-gc'] = ['-T', script.name, 'frames.o']


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](affected_controls)
