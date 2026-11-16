#!/usr/bin/env python3
"""Export RVAs must reconstruct their PE32+ target without losing address bits."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_pe_image import Pe


class ExportAddresses(Audit):
    def flags(self, flavor, base, symbol):
        definition = self.root / 'exports.def'
        definition.write_text('EXPORTS\n' + symbol + '\n')
        if flavor == 'lld-link':
            return ['/dll', '/noentry', '/nodefaultlib', f'/base:{base:#x}', '/def:' + str(definition)]
        return ['-m', 'i386pep', '--dll', '-e', 'entry', '--subsystem', 'console', f'--image-base={base:#x}', definition]

    def exported_rva(self, image):
        pe = Pe(image)
        directory, _ = pe.directory(0)
        self.assertEqual(pe.integer(directory + 20, 4), 1)
        return pe, pe.integer(pe.integer(directory + 28, 4), 4)

    def test_absolute_exports_preserve_addresses_or_fail(self):
        for target in ['x86_64-windows-msvc', 'aarch64-windows-msvc']:
            obj = self.obj('absolute', '.text\n.globl entry\nentry:ret\n.globl absval\n.set absval,0x401000\n', target)
            for flavor in (['bald', 'ld.lld', 'lld-link'] if target.startswith('x86_64') else ['lld-link']):
                with self.subTest(target=target, flavor=flavor):
                    image, _ = self.compare(flavor, [obj], self.flags(flavor, 0x400000, 'absval'))
                    pe, rva = self.exported_rva(image)
                    self.assertEqual(pe.base + rva, 0x401000)
                    self.compare(flavor, [obj], self.flags(flavor, 0x140000000, 'absval'), success=False)
                    # Source edits at the same base must not reuse a now-invalid export.
                    obj = self.obj('absolute', '.text\n.globl entry\nentry:ret\n.globl absval\n.set absval,0x3ff000\n', target)
                    self.compare(flavor, [obj], self.flags(flavor, 0x400000, 'absval'), success=False)
                    obj = self.obj('absolute', '.text\n.globl entry\nentry:ret\n.globl absval\n.set absval,0x401000\n', target)

    def test_section_exports_and_image_base_remain_representable(self):
        obj = self.obj('entry', '.text\n.globl entry\nentry:ret\n', 'x86_64-windows-msvc')
        for flavor in ['bald', 'ld.lld', 'lld-link']:
            image, _ = self.compare(flavor, [obj], self.flags(flavor, 0x140000000, 'entry'))
            pe, rva = self.exported_rva(image)
            self.assertEqual(rva, pe.sections[b'.text'][1])
            image, _ = self.compare(flavor, [obj], self.flags(flavor, 0x140000000, '__ImageBase'))
            self.assertEqual(self.exported_rva(image)[1], 0)

    def test_force_unresolved_is_specific_to_missing_exports(self):
        obj = self.obj('entry', '.text\n.globl entry\nentry:ret\n', 'x86_64-windows-msvc')
        flags = [*self.flags('lld-link', 0x140000000, 'missing'), '/force:unresolved']
        image, warning = self.compare('lld-link', [obj], flags)
        self.assertIn('undefined symbol', warning)
        self.assertEqual(self.exported_rva(image)[1], (-0x140000000) & 0xffffffff)
        zero = self.obj('zero', '.globl missing\n.set missing,0\n', 'x86_64-windows-msvc')
        self.compare('lld-link', [obj, zero], flags, success=False)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
