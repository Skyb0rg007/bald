#!/usr/bin/env python3
"""Regression coverage for correctness round 7, F1344--F1353."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf


class Round7(Audit):
    def script(self, text):
        path = self.root / 'layout.ld'
        path.write_text(text)
        return path

    def linked(self, flavor, objects, flags=(), warm=False):
        result, image = self.link(flavor, objects, flags, warm=warm)
        self.assertEqual(result.returncode, 0, result.stderr)
        return Elf(image)

    def test_f1344_equal_load_and_runtime_regions_consume_space_once(self):
        obj = self.obj('regions', '.globl _start\n_start: ret\n.section .r2,"aw"\n.quad 1,2,3,4\n.section .r3,"aw"\n.quad 5\n')
        for load in ['RAM', 'ALIAS', 'ROM']:
            script = self.script('MEMORY { ROM : ORIGIN = 0x1000, LENGTH = 4K '
                                 'RAM : ORIGIN = 0x8000, LENGTH = 40 } '
                                 'REGION_ALIAS("ALIAS", RAM); SECTIONS { '
                                 '.text : { *(.text) } > ROM '
                                 '.r2 : { *(.r2) } > RAM AT> ' + load + ' '
                                 '.r3 : { *(.r3) } > RAM }')
            for flavor in ['ld.lld', 'bald']:
                for warm in [False, True, True]:
                    e = self.linked(flavor, [obj], ['-T', script], warm)
                    self.assertEqual(e.sections['.r2'][3], 0x8000)
                    self.assertEqual(e.sections['.r3'][3], 0x8020)

    def test_f1345_lld_load_region_does_not_choose_runtime_region(self):
        obj = self.obj('flash', '.globl _start\n_start: ret\n.data\n.quad 1\n.bss\n.zero 3\n')
        for explicit in ['', '> RAM']:
            script = self.script('MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 64K '
                                 'RAM (w) : ORIGIN = 0x20000000, LENGTH = 8K } '
                                 'SECTIONS { .text : { *(.text) } '
                                 '.data : { *(.data) } ' + explicit + ' AT> FLASH '
                                 '.bss : { *(.bss) } }')
            for flavor in ['ld.lld', 'bald']:
                for warm in [False, True, True]:
                    e = self.linked(flavor, [obj], ['-T', script], warm)
                    load = 0x08000000 + e.sections['.text'][5]
                    runtime = 0x20000000 if explicit or flavor == 'ld.lld' else load
                    self.assertEqual(e.sections['.data'][3], runtime)
                    self.assertEqual(e.sections['.bss'][3], 0x20000000 + (8 if runtime == 0x20000000 else 0))
                    segment = next(p for p in e.segments if p[0] == 1 and p[3] <= runtime < p[3] + p[6])
                    self.assertEqual(segment[4] + runtime - segment[3], load)

    def test_f1346_aarch64_prel_unsigned_half_is_lld_only(self):
        for target, byteorder in [('aarch64-linux-gnu', 'little'), ('aarch64_be-linux-gnu', 'big')]:
            for directive, bits in [('.hword', 16), ('.word', 32)]:
                obj = self.obj('prel', '.data\n.globl _start\n_start: ' + directive + ' far - .\n', target)
                for value in [-(1 << (bits - 1)), (1 << (bits - 1)) - 1, 1 << (bits - 1), (1 << bits) - 1]:
                    flags = ['--defsym=far=_start+' + str(value)]
                    e = self.linked('ld.lld', [obj], flags)
                    field = e.section_bytes(e.sections['.data'])[:bits // 8]
                    self.assertEqual(int.from_bytes(field, byteorder), value % (1 << bits))
                    result, _ = self.link('bald', [obj], flags)
                    self.assertEqual(result.returncode == 0, value < (1 << (bits - 1)))
                for value in [-(1 << (bits - 1)) - 1, 1 << bits]:
                    result, _ = self.link('ld.lld', [obj], ['--defsym=far=_start+' + str(value)])
                    self.assertNotEqual(result.returncode, 0)


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
