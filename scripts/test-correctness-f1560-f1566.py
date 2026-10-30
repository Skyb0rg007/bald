#!/usr/bin/env python3
"""Real-object regressions for F1560--F1566; run with the configured toolchain."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from correctness_elf_support import Elf

parser = argparse.ArgumentParser()
parser.add_argument('--bald', type=Path, required=True)
args, rest = parser.parse_known_args()
BALD = args.bald.resolve()

class Regressions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-f1560-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for name in ['ld', 'ld.lld', 'lld-link', 'x86_64-w64-mingw32-ld']:
            (self.root / name).symlink_to(BALD)

    def run_cmd(self, argv, ok=True):
        p = subprocess.run(list(map(str, argv)), cwd=self.root, capture_output=True,
                           env={**os.environ, 'BALD_CACHE': '0'})
        if ok:
            self.assertEqual(p.returncode, 0, (argv, p.stderr.decode(errors='replace')))
        return p

    def source(self, name, text):
        p = self.root / name
        p.write_text(text)
        return p

    def asm(self, name, text, triple='x86_64-linux-gnu'):
        src = self.source(name + '.s', text)
        self.run_cmd(['llvm-mc', '-triple', triple, '-mattr=+relax' if triple.startswith('riscv') else '-mattr=', '-filetype=obj', src, '-o', name + '.o'])
        return name + '.o'

    def link(self, inputs, flags=(), flavor='ld', ok=True):
        return self.run_cmd([self.root / flavor, *flags, *inputs, '-o', 'out'], ok)


    def test_f1562_tls_modular_offset(self):
        for triple in ['x86_64-linux-gnu', 'riscv64-linux-gnu', 'aarch64-linux-gnu', 'powerpc64-linux-gnu']:
            obj = self.asm('tls', '.globl tv\n.type tv,@tls_object\n.text\n.quad 0\ntv: .long 1\n.section .tdata,"awT",@progbits\n.long 5\n', triple)
            for flavor in ['ld', 'ld.lld']:
                self.link([obj], ['-shared'], flavor)
                elf = Elf(self.root / 'out')
                tls = next(p[3] for p in elf.segments if p[0] == 7)
                value = elf.sections['.text'][3] + 8
                self.assertEqual(elf.symbols(True)['tv'][0], (value - tls) % (1 << 64))






    def test_f1560_pe_dwarf_discarded_local(self):
        for triple, prefix in [('x86_64-w64-windows-gnu', 'x86_64-w64-mingw32-ld'), ('aarch64-windows-msvc', 'lld-link')]:
            objects = []
            for i in range(2):
                objects.append(self.asm('pe' + str(i), '.section .text$foo,"xr",discard,foo\n.globl foo\nfoo: ' + ('ret' if triple.startswith('x86') else 'ret') + '\n.section .debug_info,"dr"\n.quad .text$foo\n.quad .text$foo+7\n', triple))
            flavors = [prefix, 'ld.lld', 'lld-link'] if triple.startswith('x86') else ['lld-link']
            for flavor in flavors:
                flags = ['/entry:foo', '/subsystem:console', '/debug:dwarf', '/nodefaultlib'] if flavor == 'lld-link' else ['-e', 'foo']
                if flavor == 'ld.lld':
                    flags = ['-m', 'i386pep', *flags]
                if flavor == 'lld-link':
                    self.run_cmd([self.root / flavor, *flags, *objects, '/out:out'])
                else:
                    self.link(objects, flags, flavor)
                self.run_cmd(['llvm-objcopy', '--dump-section', '.debug_info=debug.bin', 'out'])
                fields = struct.unpack('<4Q', (self.root / 'debug.bin').read_bytes()[:32])
                self.assertGreater(fields[0], 0)
                self.assertEqual(fields[1], fields[0] + 7)
                self.assertEqual(fields[2], 0)
                self.assertEqual(fields[3], 0 if flavor == prefix and flavor != 'lld-link' else 7)


    def test_f1561_riscv_mixed_merge(self):
        a = self.asm('rv', '.globl _start\n.text\n_start: call f\nf: lui a0,%hi(s)\naddi a0,a0,%lo(s)\nret\n.section .rodata.str,"ax"\ns: .asciz "hello"\n', 'riscv64-linux-gnu')
        b = self.asm('strings', '.section .rodata.str,"aMS",@progbits,1\n.asciz "world"\n.asciz "hello"\n', 'riscv64-linux-gnu')
        for flavor in ['ld', 'ld.lld']:
            sizes = []
            for flags in [[], ['--no-relax']]:
                self.link([a, b], flags, flavor)
                elf = Elf(self.root / 'out')
                h = elf.sections.get('.rodata.str', elf.sections.get('.rodata'))
                self.assertIsNotNone(h)
                self.assertIn(b'world\0', elf.section_bytes(h))
                self.assertIn(b'hello\0', elf.section_bytes(h))
                sizes.append(elf.sections['.text'][5])
            self.assertLess(sizes[0], sizes[1])


    def test_f1566_discarded_archive_weak(self):
        self.source('h.h', 'inline int twice(int x){ return x*2; }\n')
        for name, body in [('a', '#include "h.h"\nint (*member())(int);\nint (*lib())(int){ return member()==&twice ? &twice : 0; }'), ('x', '#include "h.h"\nint (*member())(int){ return &twice; }')]:
            src = self.source(name + '.cpp', body)
            self.run_cmd(['g++', '-O1', '-fPIC', '-c', src, '-o', name + '.o'])
        self.run_cmd(['ar', 'rcs', 'libx.a', 'x.o'])
        for flavor in ['ld', 'ld.lld']:
            self.link(['a.o', 'libx.a'], ['-shared', '--exclude-libs=ALL'], flavor)
            self.assertIn('_Z5twicei', Elf(self.root / 'out').symbols(True))
            main = self.source('main.cpp', '#include "h.h"\nint (*lib())(int);\nint main(){return &twice == lib() ? 0 : 1;}')
            self.run_cmd(['g++', main, '-L', self.root, '-l:out', '-Wl,-rpath,' + str(self.root), '-o', 'app'])
            self.run_cmd([self.root / 'app'])
        # A kept weak declaration still constrains visibility (F592).
        a = self.asm('strong', '.text\n.globl foo\nfoo: ret\n')
        x = self.asm('weak', '.text\n.weak foo\nfoo: ret\n.globl member\nmember: ret\n')
        self.run_cmd(['ar', 'rcs', 'libw.a', x])
        self.link([a, 'libw.a'], ['-shared', '-u', 'member', '--exclude-libs=ALL'])
        self.assertNotIn('foo', Elf(self.root / 'out').symbols(True))


if __name__ == '__main__':
    unittest.main(argv=[__file__, *rest])
