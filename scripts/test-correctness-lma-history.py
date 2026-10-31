#!/usr/bin/env python3
"""GNU LMA statement inheritance, overlay history and PHDR cursor regressions."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf


class LmaHistory(Audit):
    def test_statement_chain(self):
        for target in ['x86_64-linux-gnu', 'aarch64-linux-gnu', 'riscv64-linux-gnu']:
            obj = self.obj('a', '.section .d0,"aw"\n.byte 1,2,3,4,5,6,7,8,9\n.section .d1,"aw"\n.byte 10\n', target)
            for body in ['*(.missing)', '. += 0;', '. = .;', '. = ALIGN(8);', 's = .; KEEP(*(.missing)) e = .;']:
                for align in ['', 'ALIGN(16)']:
                    script = self.root / 'a.ld'
                    script.write_text(f'MEMORY {{ ROM : ORIGIN = 0x1000000, LENGTH = 64K RAM : ORIGIN = 0x2000000, LENGTH = 64K }} SECTIONS {{ .d0 : {{ *(.d0) }} > RAM AT> ROM .e : {align} {{ {body} }} > RAM y = LOADADDR(.e); .d1 : {{ *(.d1) }} > RAM .table : {{ QUAD(y) QUAD(LOADADDR(.e)) QUAD(LOADADDR(.d1)) }} > ROM }}')
                    result, image = self.link('bald', [obj], ['-T', script])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    data = elf(image)['sections']['.table'][1]
                    expected = 0x1000010 if align else 0x1000009
                    self.assertEqual(struct.unpack('<3Q', data), (expected, expected, 0x1000009), (target, body, align))

    def test_overlay_history(self):
        obj = self.obj('a', '.section .early,"aw"\n.space 16\n.section .data,"aw"\n.space 6\n.section .one,"aw"\n.space 7\n.section .two,"aw"\n.space 3\n.section .three,"aw"\n.space 2\n')
        script = self.root / 'a.ld'
        for early in ['.early : { *(.early) } > RAM', 'OVERLAY : { .early { *(.early) } } > RAM']:
            script.write_text(f'MEMORY {{ ROM : ORIGIN = 0x1000000, LENGTH = 64K RAM : ORIGIN = 0x2000000, LENGTH = 64K }} SECTIONS {{ {early} .data : {{ *(.data) }} > RAM AT> ROM OVERLAY : {{ .one {{ *(.one) }} .two {{ *(.two) }} .three {{ *(.three) }} }} > RAM .table : {{ QUAD(LOADADDR(.one)) QUAD(LOADADDR(.two)) QUAD(LOADADDR(.three)) }} > ROM }}')
            values = []
            for reference in [True, False]:
                result, image = self.link('bald', [obj], ['-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                values.append(elf(image)['sections']['.table'][1])
            self.assertEqual(*values)

    def test_phdr_cursor_runtime(self):
        obj = self.obj('a', '.globl _start\n.text\n_start:\n mov v(%rip), %edi\n mov $60, %eax\n syscall\n.data\n.long 0\n.section .d2,"aw"\nv: .long 42\n')
        script = self.root / 'a.ld'
        script.write_text('PHDRS { text PT_LOAD FILEHDR PHDRS; data PT_LOAD AT(0x900000); } SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } :text . = ALIGN(0x1000); .data : { *(.data) } :data .d2 : AT(ADDR(.d2) + 0x10000) { *(.d2) } :data }')
        for reference in [True, False]:
            result, image = self.link('bald', [obj], ['-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(self.tool([image]).returncode, 42)
            load = next(p for p in elf(image)['programs'] if p[0] == 1 and p[4] == 0x900000)
            self.assertEqual(load[5], 8)
            self.assertIn(b'lma', result.stderr)
            self.assertIn(b'adjusted', result.stderr)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
