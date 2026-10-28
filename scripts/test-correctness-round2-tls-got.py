#!/usr/bin/env python3
"""Unbound weak TLS offsets and Mach-O local GOT-load addresses."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, macho


class Cases(Audit):
    def test_f945_unbound_weak_local_exec_offsets(self):
        cases = [
            ('x86_64-linux-gnu', '.quad wt@tpoff\n', '.section .tbss,"awT",@nobits\n'),
            ('i386-linux-gnu', '.long wt@ntpoff\n', '.section .tbss,"awT",@nobits\n'),
            ('armv7-linux-gnueabi', '.word wt(tpoff)\n', '.section .tbss,"awT",%nobits\n'),
            ('powerpc64le-linux-gnu', '.short wt@tprel@ha, wt@tprel@l\n', '.section .tbss,"awT",@nobits\n'),
            ('s390x-linux-gnu', '.quad wt@ntpoff\n', '.section .tbss,"awT",@nobits\n'),
        ]
        for target, expression, tls in cases:
            obj = self.obj('weak', '.weak wt\n.globl _start\n.data\n_start:\n' + expression + tls + 'm: .space 8\n', target)
            for flags in [['-static'], ['-pie', '--no-dynamic-linker']]:
                for reference in [True, False]:
                    result, output = self.link('ld.lld', [obj], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, (target, result.stderr))
                    self.assertFalse(any(elf(output)['sections']['.data'][1]), target)
            if target == 'powerpc64le-linux-gnu':
                result, output = self.link('bald', [obj], ['-static'])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertFalse(any(elf(output)['sections']['.data'][1]))

    def test_f945_riscv_local_exec_and_static_ie_slots(self):
        for target, word, bits in [('riscv64-linux-gnu', '.quad', 8), ('riscv32-linux-gnu', '.word', 4)]:
            obj = self.obj('rv', '.weak wt\n.globl _start\n.text\n_start: lui a0,%tprel_hi(wt)\naddi a0,a0,%tprel_lo(wt)\nla.tls.ie a1,wt\n.section .tbss,"awT",@nobits\nm: .space 8\n', target, ['-mno-relax'])
            for reference in [True, False]:
                result, output = self.link('ld.lld', [obj], ['-static'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                sections = elf(output)['sections']
                text = sections['.text'][1]
                self.assertEqual(struct.unpack_from('<I', text)[0] >> 12, 0)
                self.assertEqual(struct.unpack_from('<I', text, 4)[0] >> 20, 0)
                self.assertEqual(sections['.got'][1][-bits:], bytes(bits))

    def test_f954_local_macho_got_load_has_the_symbol_addend(self):
        obj = self.obj('macho', '.text\n.globl _main\n_main: movq L_b@GOTPCREL(%rip),%rax\nmovl (%rax),%eax\nret\n.data\n.globl _a\n_a: .long 1\nL_b: .long 2\n.subsections_via_symbols\n', 'x86_64-apple-macos13')
        for flags in [[], ['-no_fixup_chains'], ['-fixup_chains']]:
            for reference in [True, False]:
                result, output = self.link('ld64.lld', [obj], ['-arch', 'x86_64', '-dylib', '-platform_version', 'macos', '13', '13', *flags], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                dis = self.checked(['llvm-objdump', '-d', output]).decode()
                self.assertIn('leaq', dis)
                self.assertIn('<_a+0x4>', dis)
                section_names = self.checked(['llvm-objdump', '--macho', '--section-headers', output])
                self.assertNotIn(b'__got', section_names)


if __name__ == '__main__':
    Cases.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
