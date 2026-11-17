#!/usr/bin/env python3
"""Absolute DSO symbols have no relocatable storage for a COPY relocation."""
from pathlib import Path
import platform
import sys
import unittest

from correctness_completion_support import Audit


STACK = '.section .note.GNU-stack,"",@progbits\n'


class AbsoluteCopies(Audit):
    def library(self, value):
        obj = self.obj('library', f'.globl absv\n.set absv,{value}\n'
                       '.type absv,@object\n.size absv,8\n' + STACK)
        result, library = self.link('ld.lld', [obj], ['-shared', '-soname', 'libabs.so'], output='libabs.so')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return library

    def test_copy_demand_is_rejected_in_both_personalities(self):
        obj = self.obj('address', '.text\n.globl _start\n_start:lea absv(%rip),%rdi\nret\n' + STACK)
        for mode in ['gnu', 'lld']:
            for value in [0x1234, 0, 0x4321]:
                with self.subTest(mode=mode, value=value):
                    library = self.library(value)
                    _, message = self.compare('bald', [obj, library], [f'--personality={mode}', '-no-pie'], success=False)
                    self.assertIn('COPY', message)
                    self.assertIn('absolute', message)
                    self.assertIn('absv', message)

    def test_got_and_symbolic_words_preserve_the_address_at_runtime(self):
        if not sys.platform.startswith('linux') or platform.machine().lower() not in ['x86_64', 'amd64']:
            self.skipTest('native ELF execution requires Linux x86-64')
        library = self.library(0x1234)
        for mode in ['gnu', 'lld']:
            for pie in ['-no-pie', '-pie']:
                for address in ['mov absv@GOTPCREL(%rip),%rdi', 'mov pointer(%rip),%rdi']:
                    with self.subTest(mode=mode, pie=pie, address=address):
                        obj = self.obj('safe', '.text\n.globl _start\n_start:' + address +
                                       '\ncmp $0x1234,%rdi\nsetne %dil\nmovzbl %dil,%edi\n'
                                       'mov $60,%eax\nsyscall\n.data\npointer:.quad absv\n' + STACK)
                        flags = [f'--personality={mode}', pie, '-dynamic-linker',
                                 '/lib64/ld-linux-x86-64.so.2', '-rpath', str(self.root)]
                        image, _ = self.compare('bald', [obj, library], flags)
                        self.assertNotIn(b'R_X86_64_COPY', self.checked(['readelf', '-rW', image]))
                        self.checked([image])


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
