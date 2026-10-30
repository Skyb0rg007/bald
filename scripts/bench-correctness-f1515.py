#!/usr/bin/env python3
"""F1515 emitted-relocation controls plus the F1514 boundary screen."""
from pathlib import Path
import runpy


def orphan_controls(root, run, cases):
    source = root / 'orphans.s'
    source.write_text('.text\n.globl _start\n_start:mov $60,%eax;mov $42,%edi;syscall\n' + ''.join(
        f'.section .d{i},"aw"\n.quad _start\n' for i in range(64)))
    run(['as', source.name, '-o', 'orphans.o'], 'assemble-orphans')
    script = root / 'orphans.ld'
    script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } . = ALIGN(4096); ' + ''.join(
        f'.d{i} : {{ *(.d{i}) }} ' for i in range(64)) +
        '.data : { *(.data) } .bss : { *(.bss) } .comment 0 : { *(.comment) } '
        '.symtab 0 : { *(.symtab) } .strtab 0 : { *(.strtab) } .shstrtab 0 : { *(.shstrtab) } }')
    for policy in ['place', 'warn']:
        cases.append(('orphan-' + policy, ['-flavor', 'gnu', '--emit-relocs',
                      '--orphan-handling=' + policy, '-T', script.name, 'orphans.o'], False))
    cases.append(('gnu-orphan-warn', ['--emit-relocs', '--orphan-handling=warn',
                  '-T', script.name, 'orphans.o'], False))


if __name__ == '__main__':
    runpy.run_path(str(Path(__file__).with_name('bench-correctness-f1514.py')))['main'](orphan_controls)
