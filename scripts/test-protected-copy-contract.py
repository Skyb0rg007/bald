#!/usr/bin/env python3
"""Protected data must not silently acquire independent executable storage."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit


CASES = [
    ('armv7a-linux-gnueabihf', '.syntax unified\nmovw r0, #:lower16:pv\nmovt r0, #:upper16:pv\n', '.long'),
    ('riscv64-linux-gnu', '.option norelax\nlui a0,%hi(pv)\nlw a0,%lo(pv)(a0)\n', '.quad'),
    ('powerpc-linux-gnu', '.long pv\n', '.long'),
    ('s390x-linux-gnu', 'larl %r1,pv\nlg %r2,0(%r1)\n', '.quad'),
    ('sparcv9-linux-gnu', '.quad pv\n', '.quad'),
]


class ProtectedCopies(Audit):
    def library(self, target, protected):
        obj = self.obj('library', '.data\n.globl pv\n.type pv,%object\n.size pv,4\n' +
                       ('.protected pv\n' if protected else '') + 'pv:.long 5\n', target)
        result, library = self.link('ld.lld', [obj], ['-shared', '-soname', 'libpv.so'], output='libpv.so')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        return library

    def test_unsafe_copies_fail_but_ordinary_copies_and_symbolic_pointers_work(self):
        for target, code, word in CASES:
            direct = self.obj('direct', '.text\n.globl _start\n_start:\n' + code, target)
            pointer = self.obj('pointer', '.text\n.globl _start\n_start:.byte 0\n.data\n' + word + ' pv\n', target)
            readonly = self.obj('readonly', '.text\n.globl _start\n_start:\n' + word + ' pv\n', target)
            for flavor in ['bald', 'ld.lld']:
                with self.subTest(target=target, flavor=flavor):
                    flags = ['-no-pie'] + (['--personality=gnu'] if flavor == 'bald' else [])
                    library = self.library(target, False)
                    image, _ = self.compare(flavor, [direct, library], flags)
                    self.assertIn(b'COPY', self.checked(['readelf', '-rW', image]))
                    library = self.library(target, True)
                    if target == 'powerpc-linux-gnu' and flavor == 'bald':
                        # GNU PPC32 can leave this full word symbolic instead of copying.
                        image, _ = self.compare(flavor, [direct, library], flags)
                        self.assertNotIn(b'COPY', self.checked(['readelf', '-rW', image]))
                    else:
                        self.compare(flavor, [direct, library], flags, success=False)
                    image, _ = self.compare(flavor, [pointer, library], flags)
                    relocs = self.checked(['readelf', '-rW', image])
                    self.assertNotIn(b'COPY', relocs)
                    self.assertIn(b'pv', relocs)
                    # GNU SPARC's symbolic word route also requires nocopyreloc.
                    symbolic = ['-z', 'nocopyreloc'] if target == 'sparcv9-linux-gnu' and flavor == 'bald' else []
                    image, _ = self.compare(flavor, [readonly, library], [*flags, '-z', 'notext', *symbolic])
                    relocs = self.checked(['readelf', '-rW', image])
                    self.assertNotIn(b'COPY', relocs)
                    self.assertIn(b'pv', relocs)

    def test_explicit_address_equality_waiver_remains_available(self):
        target, code, _ = CASES[1]
        direct = self.obj('direct', '.text\n.globl _start\n_start:\n' + code, target)
        library = self.library(target, True)
        image, _ = self.compare('ld.lld', [direct, library], ['-no-pie', '--ignore-data-address-equality'])
        self.assertIn(b'COPY', self.checked(['readelf', '-rW', image]))


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
