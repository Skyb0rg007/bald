#!/usr/bin/env python3
"""Regression tests for empty-description VMA/LMA state. Usage: script BALD."""
import pathlib
import subprocess
import sys
import tempfile


def run(*args):
    return subprocess.check_output(args, text=True, stderr=subprocess.PIPE)


with tempfile.TemporaryDirectory() as directory:
    root = pathlib.Path(directory)
    asm, obj, script, out = (root / x for x in ('in.s', 'in.o', 'script.ld', 'out'))
    asm.write_text('''.globl _start
.text
_start: ret
.data
.p2align 3
.quad 1
.section .ramfunc,"ax"
.byte 1
.section .table,"a"
.byte 2
.section .empty_alloc,"a",@progbits
.section .note.GNU-stack,"",@progbits
''')
    run('as', str(asm), '-o', str(obj))
    memory = 'MEMORY { ROM (rx) : ORIGIN = 0x80000, LENGTH = 0x10000 RAM (rw) : ORIGIN = 0x20000, LENGTH = 0x10000 } '
    lld_binary = root / "ld.lld"
    lld_binary.symlink_to(pathlib.Path(sys.argv[1]).resolve())
    cases = []
    for body in ('x = .;', '. = ALIGN(8);'):
        for regions in (memory, memory.replace('(rx)', '').replace('(rw)', '')):
            cases.append(('gnu-default', False, regions + 'SECTIONS { .text : { *(.text) } > ROM .data : { *(.data) } > RAM .e : { ' + body + ' } probe = .; /DISCARD/ : { *(.ramfunc .table .empty_alloc) } }', 0))
    for addresses in ('0 0', '0x90000 0xa0000'):
        a, b = addresses.split()
        cases.append(('gnu-resume', False, 'SECTIONS { . = 0x400000; .text : { *(.text) } .b ' + a + ' : { *(.missing1) } .c ' + b + ' : { *(.missing2) } .data : { *(.data) } probe = ADDR(.data); }', 0x400008))
    cases.append(('gnu-nonalloc', False, 'SECTIONS { . = 0x400000; .text : { *(.text) } .note : AT(0x500000) { *(.note.GNU-stack) } .data : { *(.data) } probe = LOADADDR(.data); }', 0x400008))
    cases.append(('gnu-allocated-zero', False, 'SECTIONS { . = 0x400000; .text : { *(.text) } .note : AT(0x500000) { *(.empty_alloc) } .data : { *(.data) } probe = LOADADDR(.data); }', 0x500008))
    for body in ('x = .;', '. += 0;', 'x = .; KEEP(*(.missing)) y = .;'):
        cases.append(('lld-empty', True, memory + 'SECTIONS { .text : { *(.text) } > ROM .e : { ' + body + ' } > RAM AT> ROM .data : { *(.data) } > RAM AT> ROM probe = LOADADDR(.data); }', 0x80008))
    for section in ('.ramfunc', '.table'):
        cases.append(('lld-reset', True, memory + 'SECTIONS { .text : { *(.text) } > ROM .data : { *(.data) } > RAM AT> ROM ' + section + ' : { *(' + section + ') } > RAM probe = LOADADDR(' + section + '); }', 0x20008))
    cases.append(('lld-reset', True, memory + 'SECTIONS { .text : { *(.text) } > ROM .data : { *(.data) } > RAM AT> RAM .ramfunc : { *(.ramfunc) } > RAM probe = LOADADDR(.ramfunc); }', 0x20008))
    for name, lld, text, expected in cases:
        script.write_text(text)
        run(str(lld_binary) if lld else sys.argv[1], '-T', str(script), str(obj), '-o', str(out))
        symbols = {row[-1]: int(row[0], 16) for line in run('nm', str(out)).splitlines() if len(row := line.split()) == 3}
        value = symbols['probe']
        if name == 'gnu-default' and 'x' in symbols:
            assert symbols['x'] == 0, symbols
        assert value == expected, (name, text, hex(value), hex(expected))
        if name == 'lld-reset':
            loads = [line.split() for line in run('readelf', '-lW', str(out)).splitlines() if line.strip().startswith('LOAD ')]
            assert any(int(row[2], 16) == expected and int(row[3], 16) == expected for row in loads), loads
        print(name, 'passed')
