#!/usr/bin/env python3
"""Linker correctness contracts that deliberately differ from GNU ld or LLD."""
from pathlib import Path
import sys
import unittest

from correctness_completion_support import Audit
from correctness_pe_image import Pe


class Contracts(Audit):
    def pe_flags(self, flavor, base):
        if flavor == 'lld-link':
            return ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/opt:noref', f'/base:{base:#x}']
        return ['-m', 'i386pep', '-e', 'entry', '--subsystem', 'console', f'--image-base={base:#x}']

    def test_addr32_preserves_addresses_or_refuses_the_link(self):
        for target in ['x86_64-windows-msvc', 'aarch64-windows-msvc']:
            obj = self.obj('addr32', '.text\n.globl entry\nentry:ret\n.data\n.long datum\ndatum:.long 42\n', target)
            flavors = ['bald', 'ld.lld', 'lld-link'] if target.startswith('x86_64') else ['lld-link']
            for flavor in flavors:
                with self.subTest(target=target, flavor=flavor):
                    flags = self.pe_flags(flavor, 0x400000)
                    image, _ = self.compare(flavor, [obj], flags)
                    pe = Pe(image)
                    data = pe.sections[b'.data'][1]
                    self.assertEqual(pe.integer(data, 4), pe.base + data + 4)
                    # A cached valid output must survive a failed changed link.
                    self.compare(flavor, [obj], self.pe_flags(flavor, 0x140000000), success=False)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
