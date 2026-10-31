#!/usr/bin/env python3
"""Script expression visibility and placement regressions."""
from pathlib import Path
import sys
import struct
import unittest
from correctness_completion_support import Audit, elf

class Finalization(Audit):
    def test_keywords(self):
        obj = self.obj('a', '.globl _start\n_start: ret\n.data\n.quad 1\n')
        for word in ['KEEP', 'FILL', 'BYTE', 'SHORT', 'LONG', 'QUAD', 'SQUAD', 'CLASS', 'INCLUDE', 'PROVIDE', 'HIDDEN', 'PROVIDE_HIDDEN', 'CONSTRUCTORS', 'CREATE_OBJECT_SYMBOLS']:
            script = self.root / 'a.ld'
            script.write_text(f'SECTIONS {{ .text 0x400000 : {{ *(.text) {word} = .; }} .data : {{ QUAD({word}) }} }}')
            self.check_data('ld.lld', obj, script)

    def check_data(self, flavor, obj, script):
        values = []
        for reference in [True, False]:
            result, image = self.link(flavor, [obj], ['-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            values.append(elf(image)['sections']['.data'][1])
        self.assertEqual(*values)

    def test_keyword_statement_assignments(self):
        obj = self.obj('a', '.globl _start\n_start: ret\n')
        for word in ['PROVIDE', 'HIDDEN', 'PROVIDE_HIDDEN', 'KEEP']:
            for body in [f'{word} = 85; SECTIONS {{ .text 0x400000 : {{ *(.text) }} .data : {{ QUAD({word}) }} }}', f'SECTIONS {{ {word} = 85; .text 0x400000 : {{ *(.text) }} .data : {{ QUAD({word}) }} }}']:
                script = self.root / 'a.ld'
                script.write_text(body)
                self.check_data('ld.lld', obj, script)

    def test_data_segment(self):
        obj = self.obj('a', '.globl _start\n_start: ret\n')
        for expr in ['v = 1 ? 6 : DATA_SEGMENT_END(.);', 'v = DEFINED(x) ? DATA_SEGMENT_END(.) : 5;', 'v = 7; v += DATA_SEGMENT_END(.);', 'v = DATA_SEGMENT_RELRO_END(0, .);', 'v = DATA_SEGMENT_RELRO_END(16, .) + 1;']:
            script = self.root / 'a.ld'
            script.write_text(f'SECTIONS {{ .text 0x400004 : {{ *(.text) {expr} }} .data : {{ QUAD(v) }} }}')
            self.check_data('bald', obj, script)

    def test_forward_empty_alignment(self):
        obj = self.obj('a', '.globl _start\n_start: ret\n')
        for clause in ['', 'ALIGN(16)', 'ALIGN(64)']:
            script = self.root / 'a.ld'
            script.write_text(f'SECTIONS {{ .text 0x10000 : {{ *(.text) }} v = ALIGNOF(.e); .e : {clause} {{ w = .; }} .data : {{ QUAD(v) QUAD(ALIGNOF(.e)) }} }}')
            self.check_data('bald', obj, script)

    def test_insert_defined(self):
        obj = self.obj('a', '.globl _start\n_start: ret\n')
        script = self.root / 'a.ld'
        script.write_text('SECTIONS { .data : { QUAD(DEFINED(x) ? 1 : 2) } } INSERT AFTER .text; x = 5;')
        self.check_data('ld.lld', obj, script)

    def test_self_loadaddr(self):
        obj = self.obj('a', '.globl _start\n_start: ret\n.data\n.quad 1\n')
        for op in ['/', '%']:
            script = self.root / 'a.ld'
            script.write_text(f'SECTIONS {{ . = 0x1000; .text : {{ *(.text) }} .data : AT(0x5000) {{ *(.data) . = . + 0x10000 {op} LOADADDR(.data); }} }}')
            self.check_data('ld.lld', obj, script)

    def test_subalign_sizes(self):
        obj = self.obj('a', '.globl _start\n_start: ret\n.data\n.quad 1\n.section .foo,"aw"\n.byte 1\n.section .foo.2,"aw"\n.byte 2\n')
        script = self.root / 'a.ld'
        for sections in ['.data : { *(.data) } .foo : SUBALIGN(256 / SIZEOF(.data)) { *(.foo .foo.2) }', '.foo : SUBALIGN(256 / SIZEOF(.data)) { *(.foo .foo.2) } .data : { *(.data) }']:
            script.write_text('SECTIONS { .text 0x10000 : { *(.text) } ' + sections + ' }')
            values = []
            for reference in [True, False]:
                result, image = self.link('bald', [obj], ['-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                row, data = elf(image)['sections']['.foo']
                values.append((row[3], row[8], data))
            self.assertEqual(*values)

    def test_raw_noload_assignment(self):
        obj = self.obj('a', '.globl _start\n_start: .long nxt\n.bss\n.skip 64\n.section .rodata,"a"\n.long 9\n')
        for assignment in ['zz = 5;', '_end = .;', 'PROVIDE(zz = 1);', 'HIDDEN(zz = .);']:
            script = self.root / 'a.ld'
            script.write_text(f'SECTIONS {{ .text 0x1000 : {{ *(.text) }} .bss (NOLOAD) : {{ *(.bss) }} {assignment} .rodata : {{ *(.rodata) }} nxt = ADDR(.rodata); }}')
            values = []
            for reference in [True, False]:
                result, image = self.link('bald', [obj], ['-T', script, '--oformat=binary'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                values.append(image.read_bytes())
            self.assertEqual(*values)

if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
