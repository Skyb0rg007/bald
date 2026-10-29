#!/usr/bin/env python3
"""Explicit unpaged starts, synthetic permissions and GNU orphan classes."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit, elf


class Geometry(Audit):
    def symbols(self, path):
        rows = self.checked(['nm', path]).decode().splitlines()
        return {r.split()[-1]: (int(r.split()[0], 16), r.split()[1]) for r in rows if len(r.split()) == 3}

    def pair(self, obj, flags, mode='bald'):
        actual, image = self.link(mode, [obj], flags, output='semantic')
        expected, reference = self.link(mode, [obj], flags, reference=True, output='reference')
        self.assertEqual(expected.returncode, 0, expected.stderr.decode())
        self.assertEqual(actual.returncode, 0, actual.stderr.decode())
        self.compare(mode, [obj], flags)
        return image, reference

    def test_f1329_renamed_synthetic_got_flags(self):
        cases = [('x86_64-linux-gnu', 'movq foo@GOTPCREL(%rip),%rax\naddq foo@GOTPCREL(%rip),%rax\nret', '.quad'),
                 ('aarch64-linux-gnu', 'adrp x0,:got:foo\nldr x0,[x0,:got_lo12:foo]\nret', '.quad'),
                 ('armv7a-linux-gnueabihf', '.syntax unified\nldr r0,1f\nbx lr\n1:.word foo(GOT)', '.word')]
        for target, code, word in cases:
            obj = self.obj('got', '.globl _start\n.text\n_start:'+code+'\n.section .rodata,"a"\n.globl foo\nfoo:'+word+' 1\n', target)
            for name in ['.got', '.loader_slots']:
                with self.subTest(target=target, name=name):
                    script = self.root/'layout.ld'
                    script.write_text('SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } '+name+' : { *(.got) } .pad : { BYTE(42); . = ALIGN(8); } .pad2 : { BYTE(43); } }')
                    image, reference = self.pair(obj, ['--no-relax', '-T', script], 'ld.lld')
                    for section in ['.pad', '.pad2']:
                        actual = elf(image)['sections'][section]
                        expected = elf(reference)['sections'][section]
                        self.assertEqual(actual[0][2] & 3, expected[0][2] & 3)
                        self.assertEqual(actual[0][2] & 3, 3)

    def test_f1429_nobits_orphan_separate_from_initialized_description(self):
        obj = self.obj('orphan', '.globl _start\n.text\n_start:ret\n.section .noinit,"aw",@nobits\n.globl ni\nni:.zero 16\n.section .keepme,"aw"\n.quad 7\n.data\n.quad 1\n')
        script = self.root/'layout.ld'
        script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } .data : { *(.data) } .noinit : { *(.keepme) } .after : { mark = .; BYTE(1) } }')
        for mode in ['bald', 'ld.lld']:
            with self.subTest(mode=mode):
                image, reference = self.pair(obj, ['-T', script], mode)
                actual, expected = self.symbols(image), self.symbols(reference)
                self.assertEqual(actual['ni'], expected['ni'])
                self.assertEqual(actual['mark'], expected['mark'])
                rows = self.checked(['readelf', '-SW', image]).decode()
                self.assertEqual(rows.count(' .noinit '), 2 if mode == 'bald' else 1)

    def test_f1418_unpaged_explicit_starts(self):
        obj = self.obj('unpaged', '.globl _start,d,b\n.text\n_start:ret\n.section .rodata,"a"\n.long 9\n.data\nd:.quad 1\n.bss\nb:.zero 8\n.section .foo,"a"\n.byte 17\n.section .note.GNU-stack,"",@progbits\n')
        for flags in [
            ['-n', '-Tdata=0x800000', '-Tbss=0x800100'],
            ['-n', '-Ttext=0x500000', '-Tdata=0x500100'],
            ['-n', '-Tbss=0x401100'],
            ['-N', '--section-start=.foo=0x300000'],
        ]:
            with self.subTest(flags=flags):
                image, reference = self.pair(obj, flags)
                actual, expected = self.symbols(image), self.symbols(reference)
                # Separate explicit BSS LOADs can require an extra program header.
                # Explicit addresses are exact; default text follows that image's headers.
                for flag in flags:
                    for option, name in [('-Ttext=', '_start'), ('-Tdata=', 'd'), ('-Tbss=', 'b')]:
                        if flag.startswith(option):
                            self.assertEqual(actual[name][0], expected[name][0])
                if not any(flag.startswith('-Ttext=') for flag in flags):
                    import struct
                    data = image.read_bytes()
                    phsize, phnum = struct.unpack_from('<HH', data, 54)
                    self.assertEqual(actual['_start'][0], 0x400000 + 64 + phsize * phnum)
                if flags == ['-n', '-Tbss=0x401100']:
                    self.assertEqual(actual['d'][0] - actual['_start'][0],
                                     expected['d'][0] - expected['_start'][0])


if __name__ == '__main__':
    Geometry.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
