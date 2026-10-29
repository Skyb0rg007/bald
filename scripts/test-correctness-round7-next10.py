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


if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
