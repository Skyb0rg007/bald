#!/usr/bin/env python3
"""Protected functions retain one address unless equality is explicitly waived."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_elf_support import Elf


CASES = [
    ('armv7a-linux-gnueabihf', 'bx lr', 'movw r0, #:lower16:pf\nmovt r0, #:upper16:pf', 'bl pf', '.long'),
    ('riscv64-linux-gnu', 'ret', '.option norelax\nlui a0,%hi(pf)\naddi a0,a0,%lo(pf)', 'call pf', '.quad'),
    ('riscv32-linux-gnu', 'ret', '.option norelax\nlui a0,%hi(pf)\naddi a0,a0,%lo(pf)', 'call pf', '.long'),
    ('aarch64-linux-gnu', 'ret', 'adrp x0,pf\nadd x0,x0,:lo12:pf', 'bl pf', '.quad'),
    ('s390x-linux-gnu', 'br %r14', 'larl %r1,pf', 'brasl %r14,pf@PLT', '.quad'),
    ('sparcv9-linux-gnu', 'retl\nnop', 'sethi %hi(pf),%g1\nor %g1,%lo(pf),%g1', 'call pf\nnop', '.quad'),
]


class ProtectedFunctions(Audit):
    def library(self, target, ret):
        obj = self.obj('library', '.text\n.globl pf\n.protected pf\n.type pf,%function\npf:\n' + ret + '\n', target)
        result, library = self.link('ld.lld', [obj], ['-shared', '-soname', 'libpf.so'], output='libpf.so')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return library

    def test_address_taking_fails_and_symbolic_pointers_and_calls_work(self):
        for target, ret, address, call, word in CASES:
            library = self.library(target, ret)
            unsafe = self.obj('unsafe', '.text\n.globl _start\n_start:\n' + address + '\n.data\n' + word + ' pf\n', target, flags=['-fno-pic'])
            pointer = self.obj('pointer', '.text\n.globl _start\n_start:\n' + ret + '\n.data\n' + word + ' pf\n', target)
            data = self.obj('data', '.data\n' + word + ' pf\n', target)
            caller = self.obj('caller', '.text\n.globl _start\n_start:\n' + call + '\n' + ret + '\n', target)
            for personality in ['gnu', 'lld']:
                with self.subTest(target=target, personality=personality):
                    flags = [f'--personality={personality}', '-no-pie']
                    self.compare('bald', [unsafe, library], flags, success=False)
                    image, _ = self.compare('bald', [pointer, library], flags)
                    self.assertEqual(Elf(image).symbols(dynamic=True)['pf'][0], 0)
                    relocs = self.checked(['readelf', '-rW', image])
                    self.assertIn(b'pf', relocs)
                    for objects in [[caller, library], [caller, data, library]]:
                        image, _ = self.compare('bald', objects, flags)
                        self.assertEqual(Elf(image).symbols(dynamic=True)['pf'][0], 0)

    def test_s390x_explicit_plt_address_retains_an_ordinary_entry(self):
        library = self.library('s390x-linux-gnu', 'br %r14')
        obj = self.obj('explicit_plt', '.text\n.globl _start\n_start:larl %r1,pf@PLT\nbr %r14\n',
                       's390x-linux-gnu')
        for personality in ['gnu', 'lld']:
            image, _ = self.compare('bald', [obj, library], [f'--personality={personality}', '-no-pie'])
            self.assertEqual(Elf(image).symbols(dynamic=True)['pf'][0], 0)
            self.assertIn(b'R_390_JMP_SLOT', self.checked(['readelf', '-rW', image]))

    def test_explicit_lld_waiver_keeps_its_meaning(self):
        target, ret, address, _, word = CASES[1]
        library = self.library(target, ret)
        obj = self.obj('unsafe', '.text\n.globl _start\n_start:\n' + address + '\n.data\n' + word + ' pf\n', target)
        image, _ = self.compare('ld.lld', [obj, library], ['-no-pie', '--ignore-function-address-equality'])
        self.assertNotEqual(Elf(image).symbols(dynamic=True)['pf'][0], 0)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
