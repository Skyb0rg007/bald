#!/usr/bin/env python3
"""PE script sizing and placement share resolved absolute expressions."""
from pathlib import Path
import sys
import struct
import unittest
from correctness_completion_support import Audit

def sections(image):
    data = image.read_bytes()
    pe = struct.unpack_from('<I', data, 60)[0]
    count = struct.unpack_from('<H', data, pe + 6)[0]
    optional = struct.unpack_from('<H', data, pe + 20)[0]
    rows = {}
    for j in range(count):
        at = pe + 24 + optional + j * 40
        size, rva, _, raw = struct.unpack_from('<4I', data, at + 8)
        rows[data[at:at+8].rstrip(b'\0')] = (rva, size, data[raw:raw+size])
    return rows

class ResolvedLayout(Audit):
    def test_assignment_free_scripts_still_validate(self):
        obj = self.obj('plain', '.text\n.globl start\nstart: ret\n', target='x86_64-w64-windows-gnu')
        script = self.root / 'plain.x'
        for expression, assertion, succeeds in [
            ('start - ADDR(.text)', '1', True),
            ('missing', '1', False),
            ('0', '0', False),
        ]:
            with self.subTest(expression=expression, assertion=assertion):
                script.write_text('SECTIONS { .text : { *(.text) } .check : { LONG(' + expression + ') } } ASSERT(' + assertion + ', "rejected");')
                result, image = self.link('bald', [obj], ['-m', 'i386pep', '-T', script, '-e', 'start'])
                self.assertEqual(result.returncode == 0, succeeds, result.stderr)
                if succeeds:
                    self.assertEqual(sections(image)[b'.check'][2], b'\0' * 4)

    def test_resolved_layout(self):
        for target, emulation, base in [('x86_64-w64-windows-gnu', 'i386pep', 0x140000000), ('i686-w64-windows-gnu', 'i386pe', 0x400000)]:
            obj = self.obj('input', '.text\n.globl start\nstart: ret\n.section .foo,"dw"\n.balign 8192\n.long 0x5a5a\n', target=target)
            for expression in ['ALIGN(0x10000)', '. + __file_alignment__', '. + SIZEOF_HEADERS', '. + SIZEOF(.text)', '. + (DEFINED(start) ? 0 : 256)', '. + __size_of_stack_commit__', 'ADDR(.foo) + 0x200', '. + __subsystem__', '. + __dll__', '. + (start - ADDR(.text))']:
                script = self.root / 'layout.x'
                script.write_text(f'SECTIONS {{ .text {base}+0x1000 : {{ *(.text) }} .foo {base}+0x31000 : {{ . = {expression}; mark = .; *(.foo) }} .check : {{ LONG(mark - ADDR(.foo)) LONG(SIZEOF(.foo)) }} }}')
                result, image = self.link('bald', [obj], ['-m', emulation, '-T', script, '-e', 'start'])
                self.assertEqual(result.returncode, 0, result.stderr)
                rows = sections(image)
                self.assertEqual(rows[b'.foo'][0], 0x31000)
                mark, size = struct.unpack_from('<II', rows[b'.check'][2])
                self.assertEqual(size, rows[b'.foo'][1])
                self.assertEqual(rows[b'.foo'][2].index(b'\x5a\x5a'), ((base + 0x31000 + mark + 8191) & -8192) - base - 0x31000)

    def test_header_expressions(self):
        obj = self.obj('header', '.text\n.globl start\nstart: ret\n.section .foo,"dw"\n.long 42\n', target='x86_64-w64-windows-gnu')
        script = self.root / 'header.x'
        script.write_text('SECTIONS { .text : { *(.text) } .foo BLOCK(__section_alignment__) : ALIGN(__file_alignment__) SUBALIGN(__file_alignment__) { mark = .; *(.foo) } }')
        result, image = self.link('bald', [obj], ['-m', 'i386pep', '-T', script, '-e', 'start'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(sections(image)[b'.foo'][2][:4], b'\x2a\0\0\0')

    def test_repeated_output(self):
        obj = self.obj('repeat', '.text\n.globl start\nstart: ret\n', target='x86_64-w64-windows-gnu')
        script = self.root / 'repeat.x'
        script.write_text('SECTIONS { .text : { *(.text) } .foo : { LONG(1) } .foo : { mark = .; LONG(2) } .check : { LONG(mark - ADDR(.foo)) LONG(SIZEOF(.foo)) } }')
        result, image = self.link('bald', [obj], ['-m', 'i386pep', '-T', script, '-e', 'start'])
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = sections(image)
        self.assertEqual(rows[b'.foo'][2], struct.pack('<II', 1, 2))
        self.assertEqual(rows[b'.check'][2], struct.pack('<II', 4, 8))

    def test_insert(self):
        obj = self.obj('insert', '.text\n.globl start\nstart: ret\n.section .foo,"dw"\n.long 42\n', target='x86_64-w64-windows-gnu')
        for address in ['.foo __image_base__ + 0x100000 :', '. = __image_base__ + 0x100000; .foo :']:
            script = self.root / 'insert.x'
            script.write_text(f'SECTIONS {{ {address} {{ *(.foo) }} }} INSERT AFTER .text;')
            result, image = self.link('bald', [obj], ['-m', 'i386pep', '-T', script, '-e', 'start'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sections(image)[b'.foo'][0], 0x100000)

    def test_implicit(self):
        obj = self.obj('implicit', '.text\n.globl start\nstart: mov $answer, %eax; mov $provided, %edx; ret\n', target='x86_64-w64-windows-gnu')
        script = self.root / 'implicit.x'
        script.write_text('answer = 42; PROVIDE(provided = answer + 1);')
        result, image = self.link('bald', [obj, script], ['-m', 'i386pep', '-e', 'start'])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(b'\xb8\x2a\0\0\0\xba\x2b\0\0\0', sections(image)[b'.text'][2])

if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
