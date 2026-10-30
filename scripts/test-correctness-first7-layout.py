#!/usr/bin/env python3
"""Empty LLD descriptions and overwrite convergence (F1517/F1518)."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()

class Layout(Audit):
    def test_empty_section_queries_do_not_retain_the_owner(self):
        obj = self.obj('input', '.globl _start\n.text\n_start: ret\n.data\n.quad 1\n.bss\n.zero 16\n')
        script = self.root/'layout.ld'
        for expr in ('LOADADDR(.text)', 'LOADADDR(.text)+SIZEOF(.text)', 'ADDR(.text)'):
            script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } . = 0x20000; '
                              '.empty : AT(' + expr + ') { *(.missing) } .data : { *(.data) } .bss : { *(.bss) } }')
            for reference in (True, False):
                result, image = self.link('ld.lld', [obj], ['-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                self.assertNotIn('.empty', elf(image)['sections'])
                rows = self.checked(['readelf', '-lW', image]).decode().splitlines()
                for row in rows:
                    if row.strip().startswith('LOAD'):
                        fields = row.split()
                        self.assertEqual(fields[2], fields[3])
            self.compare('ld.lld', [obj], ['-T', script])
            self.compare('ld.lld', [obj], ['-T', script])

    def test_real_symbol_at_expression_still_retains_owner(self):
        obj = self.obj('symbol', '.globl _start\n.text\n_start: ret\n.data\n.quad 1\n')
        script = self.root/'symbol.ld'
        script.write_text('SECTIONS { .text 0x10000 : { *(.text) } . = 0x20000; '
                          '.empty : AT(_start + 0x1000) { *(.missing) } .data : { *(.data) } }')
        for reference in (True, False):
            result, image = self.link('ld.lld', [obj], ['-T', script], reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr.decode())
            self.assertIn('.empty', elf(image)['sections'])

    def test_overwrite_alignment_with_note_and_bss(self):
        obj = self.obj('input', '.globl _start\n.text\n_start: ret\n.data\n.long 1\n.bss\n.zero 32\n'
                       '.section .note.x,"a",@note\n.p2align 2\n.long 4,4,1\n.asciz "abc"\n.long 0\n')
        script = self.root/'overwrite.ld'
        for alignment in (16, 64, 4096):
            script.write_text(f'OVERWRITE_SECTIONS {{ .data ALIGN({alignment}) : {{ begin = .; *(.data) end = .; }} }}')
            for reference in (True, False):
                result, image = self.link('ld.lld', [obj], ['-T', script], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr.decode())
                parsed = elf(image)
                self.assertEqual(parsed['sections']['.data'][0][3] % alignment, 0)
                self.assertEqual(parsed['sections']['.data'][1], b'\x01\0\0\0')
            self.compare('ld.lld', [obj], ['-T', script])
            self.compare('ld.lld', [obj], ['-T', script])

    def test_overwrite_glibc_runtime(self):
        source = self.root/'main.c'
        source.write_text('#include <stdio.h>\nint value=5; int main(void){printf("%d\\n",value);return value!=5;}\n')
        script = self.root/'runtime.ld'
        script.write_text('OVERWRITE_SECTIONS { .data ALIGN(64) : { *(.data .data.*) } }')
        for reference in (True, False):
            if reference:
                from reference_lld import reference_lld
                linker = reference_lld('ld.lld')
            else:
                linker = self.root/'ld.lld'
            image = self.root/'runtime'
            self.checked(['clang', f'--ld-path={linker}', source, '-Wl,-T,' + str(script), '-o', image])
            self.assertEqual(self.checked([image]), b'5\n')

if __name__ == '__main__':
    unittest.main()
