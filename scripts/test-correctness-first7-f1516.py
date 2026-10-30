#!/usr/bin/env python3
"""Ignored PROVIDE_HIDDEN visibility, without evaluating its missing RHS (F1516)."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols

Audit.binary = Path(sys.argv.pop(1)).resolve()

class Hidden(Audit):
    def test_ignored_provide_visibility_and_value(self):
        obj = self.obj('input', '.text\n.globl get\n.type get,@function\nget: mov pointer(%rip),%rax\nret\n.data\npointer: .quad alias\n')
        for definition in ('alias = 0x12345;', 'PROVIDE(alias = 0x12345);', ''):
            script = self.root/'symbols.ld'
            script.write_text(definition + ' PROVIDE_HIDDEN(alias = ' + ('missing' if definition else '3') + ');')
            for flavor in ('bald', 'ld.lld'):
                flags = ['-shared', '-Bsymbolic', '-z', 'noexecstack', script]
                if not definition:
                    flags = ['--defsym', 'alias=0x12345', *flags]
                for reference in (True, False):
                    result, image = self.link(flavor, [obj], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, (definition, flavor, reference, result.stderr.decode()))
                    parsed = elf(image)
                    self.assertEqual(elf_symbols(parsed)['alias'][0], 0x12345)
                    self.assertEqual(elf_symbols(parsed)['alias'][2], 0 if flavor == 'bald' else 1)
                    dyn = self.checked(['readelf', '--dyn-syms', '-W', image]).decode()
                    self.assertEqual(' alias' in dyn, flavor == 'ld.lld')
                    self.checked([sys.executable, '-c',
                                  'import ctypes,sys; lib=ctypes.CDLL(sys.argv[1]); '
                                  'lib.get.restype=ctypes.c_void_p; assert lib.get()==0x12345', image])
                self.compare(flavor, [obj], flags)
                self.compare(flavor, [obj], flags)

if __name__ == '__main__':
    unittest.main()
