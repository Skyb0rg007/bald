#!/usr/bin/env python3
"""An absolute PE32+ ADDR32NB target must fit the unsigned RVA domain."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_pe_image import Pe


class RvaAddresses(Audit):
    def flags(self, flavor, base):
        if flavor == 'lld-link':
            return ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/opt:noref', f'/base:{base:#x}']
        return ['-m', 'i386pep', '-e', 'entry', '--subsystem', 'console', f'--image-base={base:#x}']

    def test_absolute_rvas_reconstruct_the_target_in_full_and_cached_links(self):
        for target in ['x86_64-windows-msvc', 'aarch64-windows-msvc']:
            use = self.obj('use', '.text\n.globl entry\nentry:ret\n.data\n.rva absval\n', target)
            definition = '.globl absval\n.set absval,VALUE\n'
            for flavor in (['bald', 'ld.lld', 'lld-link'] if target.startswith('x86_64') else ['lld-link']):
                with self.subTest(target=target, flavor=flavor):
                    obj = self.obj('absolute', definition.replace('VALUE', '0x401000'), target)
                    flags = self.flags(flavor, 0x400000)
                    image, _ = self.compare(flavor, [use, obj], flags)
                    pe = Pe(image)
                    self.assertEqual(pe.base + pe.integer(pe.sections[b'.data'][1], 4), 0x401000)
                    self.compare(flavor, [use, obj], self.flags(flavor, 0x140000000), success=False)
                    obj = self.obj('absolute', definition.replace('VALUE', '0x3ff000'), target)
                    self.compare(flavor, [use, obj], flags, success=False)

    def test_a_negative_addend_can_reach_the_unsigned_rva_limit(self):
        obj = self.obj('limit', '.text\n.globl entry\nentry:ret\n.data\n.rva absval-1\n',
                       'x86_64-windows-msvc')
        flags = [*self.flags('bald', 0x400000), '--defsym=absval=0x100400000']
        image, _ = self.compare('bald', [obj], flags)
        pe = Pe(image)
        self.assertEqual(pe.integer(pe.sections[b'.data'][1], 4), 0xffffffff)

    def test_forced_missing_rvas_do_not_exempt_defined_absolute_zero(self):
        for target in ['x86_64-windows-msvc', 'aarch64-windows-msvc']:
            use = self.obj('missing', '.text\n.globl entry\nentry:ret\n.data\n.rva missing\n', target)
            zero = self.obj('zero', '.globl missing\n.set missing,0\n', target)
            flags = [*self.flags('lld-link', 0x140000000), '/force:unresolved']
            image, warning = self.compare('lld-link', [use], flags)
            self.assertIn('undefined symbol', warning)
            pe = Pe(image)
            self.assertEqual(pe.integer(pe.sections[b'.data'][1], 4), (-pe.base) & 0xffffffff)
            self.compare('lld-link', [use, zero], flags, success=False)

    def test_i386_retains_native_address_wrapping(self):
        obj = self.obj('i386', '.text\n.globl _entry\n_entry:ret\n.data\n.rva absval\n.globl absval\n.set absval,0x1234\n',
                       'i686-windows-msvc')
        image, _ = self.compare('lld-link', [obj], [*self.flags('lld-link', 0x400000), '/safeseh:no'])
        pe = Pe(image)
        self.assertEqual((pe.base + pe.integer(pe.sections[b'.data'][1], 4)) & 0xffffffff, 0x1234)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
