#!/usr/bin/env python3
"""Frozen F1648–F1659 real-object regressions; use --bald PATH."""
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

class FourthDozen(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='fourth-dozen-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        for name in ['ld', 'ld.lld', 'lld-link']:
            (self.root / name).symlink_to(args.bald.resolve())

    def run_tool(self, *argv, ok=True, cache=False):
        p = subprocess.run(list(map(str, argv)), cwd=self.root, capture_output=True,
                           env={**os.environ, 'BALD_CACHE': str(self.root / 'cache') if cache else '0'}, timeout=120)
        if ok:
            self.assertEqual(p.returncode, 0, (argv, p.stdout, p.stderr))
        return p

    def obj(self, source, target='x86_64-linux-gnu', name='a'):
        (self.root / (name + '.s')).write_text(source)
        self.run_tool('clang', '--target=' + target, '-c', name + '.s', '-o', name + '.o')
        return name + '.o'

    def link(self, *flags, lld=False, ok=True, cache=False):
        return self.run_tool(self.root / ('ld.lld' if lld else 'ld'), *flags, '-o', 'out', ok=ok, cache=cache)

    def script(self, text):
        (self.root / 's.ld').write_text(text)
        return ['-T', 's.ld']

    def image(self):
        return Elf(self.root / 'out')

    def test_f1648_empty_subsystem_version(self):
        self.obj('.text\n.globl main\nmain: ret\n', 'x86_64-pc-windows-msvc')
        for name in ['console', 'windows']:
            self.run_tool(self.root / 'lld-link', 'a.o', '/entry:main', '/subsystem:' + name + ',', '/out:out')
            data = (self.root / 'out').read_bytes()
            pe = struct.unpack_from('<I', data, 0x3c)[0]
            self.assertEqual(struct.unpack_from('<HH', data, pe + 24 + 48), (6, 0))

    def test_f1649_architecture_operands(self):
        self.obj('.text\n.globl _start\n_start: mov $60,%eax; mov $7,%edi; syscall\n')
        for flags in [('-A', 'i386:x86-64'), ('-Ai386:x86-64',)]:
            self.link(*flags, 'a.o')
            self.assertEqual(self.run_tool(self.root / 'out', ok=False).returncode, 7)
        self.assertNotEqual(self.link('-Ai386:x86-64', 'a.o', lld=True, ok=False).returncode, 0)

    def test_f1650_movw_opcodes(self):
        self.obj('.text\n.globl _start\nfar: nop\n_start: movz x5, #:prel_g0_nc:far\nmovz x6, #:prel_g1_nc:far\nmovz x8, #:prel_g3:far\nmovz x9, #:tprel_g0_nc:t-0x100\nret\n.section .tbss,"awT",@nobits\nt: .space 8\n', 'aarch64-linux-gnu')
        self.link('a.o', lld=True)
        e = self.image()
        words = struct.unpack('<4I', e.bytes_at(e.symbols()['_start'][0], 16))
        self.assertEqual(words, (0x92800065, 0x92a00006, 0xd2ffffe8, 0x92801de9))
        self.link('a.o')
        e = self.image()
        words = struct.unpack('<3I', e.bytes_at(e.symbols()['_start'][0], 12))
        self.assertEqual(words, (0xd29fff85, 0xd2bfffe6, 0x92e00008))

    def test_f1651_absolute_fields(self):
        self.obj('.text\n.globl _start\n_start: movz x0, #:abs_g0:sz16\nmovz x1, #:abs_g1:sz\nret\n.data\n.long sz\n.hword sz16\n', 'aarch64-linux-gnu')
        for mode in ['-pie', '-shared']:
            for scripted in [False, True]:
                flags = self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } sz = 0x1234; sz16 = 0x10; }') if scripted else ['--defsym', 'sz=0x1234', '--defsym', 'sz16=0x10']
                self.link('a.o', mode, *flags)
                e = self.image()
                self.assertEqual(e.section_bytes(e.sections['.data'])[:6], bytes.fromhex('341200001000'))
                self.assertNotIn('.rela.dyn', e.sections)
        self.assertNotEqual(self.link('a.o', '-shared', '--defsym', 'sz=_start', '--defsym', 'sz16=0x10', ok=False).returncode, 0)
        bad = self.script('SECTIONS { .text : { *(.text) } .data : { *(.data) } sz = .; sz16 = .; }')
        self.assertNotEqual(self.link('a.o', '-shared', *bad, ok=False).returncode, 0)

    def test_f1652_writable_prel(self):
        for section, allowed in [('.data', True), ('.section .rodata', False)]:
            self.obj('.text\n.globl g\n.type g,%function\ng: ret\n' + section + '\n.word g-.\n.xword g-.\n', 'aarch64-linux-gnu')
            p = self.link('a.o', '-shared', ok=False)
            self.assertEqual(p.returncode == 0, allowed, p.stderr)
            if allowed:
                e = self.image()
                h = e.sections['.data']
                a, b = struct.unpack('<iq', e.section_bytes(h))
                self.assertEqual((h[3] + a, h[3] + 4 + b), (e.symbols()['g'][0],) * 2)
            self.assertNotEqual(self.link('a.o', '-shared', lld=True, ok=False).returncode, 0)

    def test_f1653_scheduled_tls_and_retained(self):
        self.obj('.text\n.globl _start\n_start: adrp x6, :gottprel:v+8\nmrs x0, tpidr_el0\nldr x7, [x6, #:gottprel_lo12:v+8]\nret\n.section .tbss,"awT",@nobits\nv: .space 16\n', 'aarch64-linux-gnu')
        for lld in [False, True]:
            for mode in [[], ['-pie']]:
                self.link('a.o', *mode, '--emit-relocs', lld=lld)
                e = self.image()
                words = struct.unpack('<3I', e.bytes_at(e.symbols()['_start'][0], 12))
                self.assertEqual(words, (0xd2a00006, 0xd53bd040, 0xf2800307))
                text = self.run_tool('readelf', '-rW', 'out').stdout
                self.assertIn(b'R_AARCH64_TLSLE_MOVW_TPREL_G1', text)
                self.assertNotIn(b'R_AARCH64_TLSIE_', text)

    def test_f1654_tls_got_addends(self):
        self.obj('.text\n.globl _start\n_start: adrp x6, :gottprel:v+8\nldr x6, [x6, #:gottprel_lo12:v+8]\nret\n.section .tbss,"awT",@nobits\nv: .space 16\n', 'aarch64-linux-gnu')
        for lld in [False, True]:
            self.link('a.o', '-shared', lld=lld)
            e = self.image()
            start = e.symbols()['_start'][0]
            adrp, ldr = struct.unpack('<2I', e.bytes_at(start, 8))
            imm = ((adrp >> 29) & 3) | (((adrp >> 5) & 0x7ffff) << 2)
            if imm & 0x100000: imm -= 0x200000
            address = (start & ~4095) + imm * 4096 + ((ldr >> 10) & 4095) * 8
            reloc = e.sections['.rela.dyn']
            slot = struct.unpack_from('<Q', e.section_bytes(reloc))[0]
            self.assertEqual(address, slot + (8 if lld else 0))

    def test_f1655_radix_suffixes(self):
        self.obj('.globl _start, add, ao, cab, fed\n.text\n_start: ret\nadd: ret\nao: ret\ncab: ret\nfed: ret\n')
        self.link('a.o', *self.script('SECTIONS { . = 0x400000; .text : { *(.text) } x1 = add; x2 = ao; x3 = cab; x4 = fed; }'))
        syms = self.image().symbols()
        for name in ['x1', 'x2', 'x3', 'x4']:
            self.assertEqual((syms[name][0], syms[name][4]), (0, 0xfff1))
        self.link('a.o', '--defsym', 'a=dd')
        self.assertEqual(self.image().symbols()['a'][0], 0)

    def test_f1656_relro_load_start(self):
        self.obj('.globl _start\n.text\n_start: mov $60,%eax; xor %edi,%edi; syscall\n.section .data.rel.ro,"aw"\n.quad _start\n.zero 200\n.section .init_array,"aw"\n.quad _start\n.data\n.quad 1\n.bss\n.zero 64\n')
        script = self.script('SECTIONS { . = SEGMENT_START("text-segment", 0x400000) + SIZEOF_HEADERS; .text : { *(.text) } . = DATA_SEGMENT_ALIGN (0x10000, 0x1000); .init_array : { KEEP(*(.init_array)) } .data.rel.ro : { *(.data.rel.ro) } .got : { *(.got) } . = DATA_SEGMENT_RELRO_END (0, .); .got.plt : { *(.got.plt) } .data : { *(.data) } . = ALIGN(8); .bss : { *(.bss) } . = DATA_SEGMENT_END (.); }')
        self.link('a.o', *script, '-z', 'relro', '-z', 'max-page-size=0x200000')
        e = self.image()
        self.assertNotIn(0x6474e552, [p[0] for p in e.segments])
        self.assertEqual(e.symbols()['_start'][0], 0x4000b0)
        self.assertEqual(self.run_tool(self.root / 'out', ok=False).returncode, 0)

    def test_f1657_same_pair_lma(self):
        self.obj('.globl _start\n.text\n_start: ret\n.section .d3,"aw"\n.byte 1\n.data\n.p2align 4\n.quad 1\n')
        script = self.script('MEMORY { rom (rx) : ORIGIN = 0x1000, LENGTH = 64K ram (rw) : ORIGIN = 0x20004, LENGTH = 64K } SECTIONS { .text : { *(.text) } > rom .d3 : { *(.d3) } > ram AT> rom .data : { *(.data) } > ram AT> rom result = LOADADDR(.data); }')
        self.link('a.o', *script, lld=True)
        self.assertEqual(self.image().symbols()['result'][0], 0x100d)
        script = self.script('MEMORY { rom (rx) : ORIGIN = 0x1000, LENGTH = 64K ram (rw) : ORIGIN = 0x20004, LENGTH = 64K } SECTIONS { .text : { *(.text) } > rom .d3 : { *(.d3) } > ram AT> rom .data 0x20800 : { *(.data) } > ram AT> rom result = LOADADDR(.data); }')
        self.link('a.o', *script, lld=True)
        self.assertEqual(self.image().symbols()['result'][0], 0x17fd)

    def test_f1658_created_empty_alignment(self):
        self.obj('.text\n.globl _start\n_start: ret\n.data\n.byte 2\n')
        for function, expected in [('ADDR', 1), ('LOADADDR', 1), ('SIZEOF', 0)]:
            for before in [True, False]:
                reference = f'v11 = {function}(.o8);'
                body = f'SECTIONS {{ .text : {{ *(.text) }} {reference if before else ""} .o8 : {{ *(.nothing) }} v10 = ALIGNOF(.o8); {reference if not before else ""} .data : {{ *(.data) }} }}'
                self.link('a.o', *self.script(body))
                self.assertEqual(self.image().symbols()['v10'][0], expected)

    def test_f1659_class_spill(self):
        self.obj('.globl _start\n.text\n_start: ret\n' + ''.join(f'.section .a{i},"a"\n.globl a{i}\na{i}: .zero {size}\n' for i, size in enumerate([10, 20, 30, 5], 1)))
        script = self.script('MEMORY { m1 : ORIGIN = 0x400000, LENGTH = 0x30 m2 : ORIGIN = 0x500000, LENGTH = 0x100 } SECTIONS { CLASS(c) { *(.a*) } .text : { *(.text) } > m2 .o1 : { CLASS(c) } > m1 .o2 : { begin = .; CLASS(c) end = .; } > m2 }')
        self.link('a.o', *script, lld=True)
        e = self.image()
        self.assertEqual((e.sections['.o1'][3], e.sections['.o1'][5], e.sections['.o2'][3], e.sections['.o2'][5]), (0x400000, 30, 0x500001, 35))
        syms = e.symbols()
        self.assertEqual([syms[f'a{i}'][0] for i in range(1, 5)], [0x400000, 0x40000a, 0x500001, 0x50001f])
        self.assertEqual((syms['begin'][0], syms['end'][0]), (0x500001, 0x500024))
        for _ in range(2):
            self.link('a.o', *script, lld=True, cache=True)
            self.assertEqual(self.image().symbols()['a3'][0], 0x500001)
        path = self.root / 's.ld'
        path.write_text(path.read_text().replace('LENGTH = 0x30', 'LENGTH = 0x40'))
        self.link('a.o', *script, lld=True, cache=True)
        self.assertEqual((self.image().sections['.o1'][5], self.image().sections['.o2'][5]), (60, 5))
        retained = (self.root / 'out').read_bytes()
        self.link('a.o', *script, lld=True)
        self.assertEqual(retained, (self.root / 'out').read_bytes())


    def test_f1659_multiple_selectors_and_spill_destinations(self):
        self.obj('.text\n.globl _start\n_start: ret\n' + ''.join(f'.section .{name},"a"\n.globl {name}\n{name}: .zero 10\n' for name in ['a1', 'a2', 'b1']))
        script = self.script('MEMORY { m1 : ORIGIN = 0x400000, LENGTH = 16 m2 : ORIGIN = 0x500000, LENGTH = 16 m3 : ORIGIN = 0x600000, LENGTH = 64 } SECTIONS { CLASS(c) { *(.a*) *(.b*) } .text : { *(.text) } > m3 .o1 : { CLASS(c) CLASS(c) } > m1 .o2 : { CLASS(c) } > m2 .o3 : { CLASS(c) } > m3 }')
        self.link('a.o', *script, lld=True)
        e = self.image()
        self.assertEqual([e.sections[name][5] for name in ['.o1', '.o2', '.o3']], [10, 10, 10])
        self.assertEqual([e.symbols()[name][0] for name in ['a1', 'a2', 'b1']], [0x400000, 0x500000, 0x600001])
        path = self.root / 's.ld'
        path.write_text(path.read_text().replace('LENGTH = 64', 'LENGTH = 5'))
        self.assertNotEqual(self.link('a.o', *script, lld=True, ok=False).returncode, 0)

if __name__ == '__main__':
    unittest.main(argv=[__file__, *rest])
