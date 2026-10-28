#!/usr/bin/env python3
"""GNU selector/phase rules and LLD data-command expression contracts."""
import json
import struct
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, elf
from correctness_elf_facts import elf as facts


class Expressions(Audit):
    def script(self, text):
        script = self.root/'script.ld'
        script.write_text(text)
        return ['-T', script]

    def test_f466_section_backslashes_are_literal_only_in_gnu_mode(self):
        source = '.globl _start\n_start: ret\n'
        for i,name in enumerate(['.text.*', '.text.\\q', '.text.?'], 1):
            source += f'.section {json.dumps(name)},"ax"\n.byte {i}\n'
        obj = self.obj('selectors', source)
        flags = self.script('SECTIONS { . = 0x10000; .picked : { *(.text.\\*) } .text : { *(.text) *(.text.*) } }')
        for flavor, expected in [('bald', b'\x02'), ('ld.lld', b'\x01')]:
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(elf(image)['sections']['.picked'][1], expected)

    def test_f470_explicit_at_loadaddr_clears_gnu_dot_provenance(self):
        obj = self.obj('load', '.globl _start\n_start: ret\n.data\n.quad absolute_result\n.bss\n.space 3\n')
        flags = self.script('SECTIONS { .text 0x10000 : { *(.text) } .data 0x20000 : AT(0x30000) { *(.data) } .bss : { *(.bss) } } absolute_result = . + LOADADDR(.data);')
        for reference in [True, False]:
            result, image = self.link('bald', [obj], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(facts(image)['symbols']['absolute_result']['section'], 'ABS')

    def test_f471_absolute_numbers_in_dot_assignments_are_not_plain_advances(self):
        obj = self.obj('dot', '.globl _start\n_start: ret\n.data\n.space 0x15\n')
        for expression in ['. + ABSOLUTE(2)', 'ABSOLUTE(2) + .', '. + ABSOLUTE(2) + 0', '. + (ABSOLUTE(2) + 0)', '. + ABSOLUTE(ABSOLUTE(2))', '. + MAX(ABSOLUTE(2), 1)']:
            flags = self.script('SECTIONS { .text 0x10000 : { *(.text) } .data 0x20000 : AT(0x30000) { *(.data) . = '+expression+'; y = .; } }')
            values=[]
            for reference in [True, False]:
                result, image = self.link('bald', [obj], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                values.append(facts(image)['symbols']['y']['value'])
            self.assertEqual(values, [0x40017, 0x40017], expression)

    def test_f472_gnu_dot_assignments_cannot_read_an_unprocessed_vma(self):
        obj = self.obj('phase', '.globl _start\n_start: ret\n.data\n.byte 1\n')
        for expression in ['!ADDR(.text)', '(ADDR(.data) != 1)', '(LOADADDR(.data) != 1)']:
            flags = self.script('SECTIONS { .text 0x10000 : { *(.text) . = . + '+expression+'; } .data : { *(.data) } }')
            for reference in [True, False]:
                result, _ = self.link('bald', [obj], flags, reference=reference)
                self.assertNotEqual(result.returncode, 0, expression)
        flags = self.script('SECTIONS { .text 0x10000 : { *(.text) . = . + (1 ? 0 : ADDR(.data)); } .data : { *(.data) } }')
        result, _ = self.link('bald', [obj], flags)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_f473_lld_data_rejects_explicit_dot_but_accepts_implicit_alignment(self):
        obj = self.obj('data', '.globl _start\n_start: ret\n')
        for expression in ['.', '. - ADDR(.text)', '1 << (. & 15)']:
            flags = self.script('SECTIONS { .text 0x10000 : { *(.text) QUAD('+expression+') } }')
            for reference in [True, False]:
                result, _ = self.link('ld.lld', [obj], flags, reference=reference)
                self.assertNotEqual(result.returncode, 0, expression)
                self.assertIn(b'unable to get location counter value', result.stderr)
        flags = self.script('SECTIONS { .text 0x10000 : { *(.text) QUAD(ALIGN(16)) } }')
        result, _ = self.link('ld.lld', [obj], flags)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_f474_lld_data_suppresses_only_the_recorded_move_abs_error(self):
        obj = self.obj('relative', '.globl _start\n_start: ret\n')
        flags = self.script('SECTIONS { .text 0x10000 : { *(.text) r0 = .; QUAD(r0 + r0) QUAD(r0 & r0) QUAD(r0 ^ r0) } }')
        for reference in [True, False]:
            result, image = self.link('ld.lld', [obj], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(struct.unpack_from('<3Q', elf(image)['sections']['.text'][1], 1), (0x20002, 0x10001, 0))
        flags = self.script('SECTIONS { .text 0x10000 : { *(.text) r0 = .; r1 = r0 + r0; } }')
        result, _ = self.link('ld.lld', [obj], flags)
        self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    Expressions.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
