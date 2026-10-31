#!/usr/bin/env python3
"""Matched instruction controls for the F1700-F1707 repairs."""
from pathlib import Path
import runpy


def controls(root, run, cases):
    for global_names in [False, True]:
        name = 'unwind-global' if global_names else 'unwind-local'
        source = '.text\n.globl _start\n_start: ret\n'
        for i in range(1024):
            label = f'f{i}'
            source += (f'.globl {label}\n' if global_names else '')
            source += f'.type {label},@function\n{label}:\n'
            source += 'ret\n' if global_names else '.cfi_startproc\nret\n.cfi_endproc\n'
        if global_names:
            source += '.section .eh_frame,"a",@progbits\n.Lcie:\n.long .Lcend-.Lcbody\n.Lcbody:\n.long 0\n.byte 1\n.asciz "zR"\n.uleb128 1\n.sleb128 -8\n.byte 16\n.uleb128 1\n.byte 0x1b\n.p2align 3\n.Lcend:\n'
            for i in range(1024):
                source += f'.long .Le{i}-.Lb{i}\n.Lb{i}:\n.long .-.Lcie\n.long f{i}-.\n.long 1\n.uleb128 0\n.p2align 3\n.Le{i}:\n'
        (root / (name + '.s')).write_text(source)
        run(['as', name + '.s', '-o', name + '.o'])
        if global_names:
            assert b'f1023' in run(['llvm-readobj', '--relocations', name + '.o']).stdout
        cases[name] = ['-flavor', 'gnu', '--eh-frame-hdr', name + '.o']
    for section in ['ctors', 'init_array']:
        source = '.text\n.globl _start\n_start: ret\n'
        for i in range(1024):
            priority = (i * 509) % 65535
            source += f'.section .{section}.{priority:05d},"aw",@progbits\n.quad _start\n'
        (root / (section + '.s')).write_text(source)
        run(['as', section + '.s', '-o', section + '.o'])
        cases[section] = ['-flavor', 'gnu', section + '.o']
    objects = []
    for i in range(34):
        name = 'crtbeginS' if i == 0 else 'crtendS' if i == 33 else f'ctor_member{i}'
        source = ('.text\n.globl _start\n_start: ret\n' if i == 0 else '')
        source += '.section .ctors,"aw",@progbits\n.quad _start\n'
        (root / (name + '.s')).write_text(source)
        run(['as', name + '.s', '-o', name + '.o'])
        objects.append(name + '.o')
    cases['ctors-crt'] = ['-flavor', 'gnu', *objects]


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-round7-fourth10.py')))['main'](controls)
