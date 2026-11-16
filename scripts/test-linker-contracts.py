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

    def test_arm64_addr32_is_repaired_when_the_image_moves(self):
        for target in ['aarch64-windows-msvc', 'x86_64-windows-msvc']:
            obj = self.obj('rebase', '.text\n.globl entry\nentry:ret\n.data\n.long datum-4\ndatum:.long 42\n', target)
            for fixed in [False, True]:
                with self.subTest(target=target, fixed=fixed):
                    flags = self.pe_flags('lld-link', 0x400000) + (['/fixed'] if fixed else ['/fixed:no'])
                    if fixed and target.startswith('aarch64'):
                        self.compare('lld-link', [obj], flags, success=False)
                        continue  # ARM64 images require ASLR; /FIXED remains an error.
                    image, _ = self.compare('lld-link', [obj], flags)
                    pe = Pe(image)
                    data = pe.sections[b'.data'][1]
                    self.assertEqual(pe.integer(data, 4), pe.base + data)
                    if fixed:
                        self.assertEqual(pe.directory(5), (0, 0))
                    else:
                        self.assertEqual(pe.rebase(0x230000), [data])
                        self.assertEqual(pe.integer(data, 4), pe.base + data)

    def test_rel32_overflow_fails_in_every_pe_personality(self):
        obj = self.obj('relative', '.text\n.globl entry\nentry:ret\n.data\n.long entry-.-0x80000000\n',
                       'x86_64-windows-msvc')
        for flavor in ['bald', 'ld.lld', 'lld-link']:
            self.compare(flavor, [obj], self.pe_flags(flavor, 0x140000000), success=False)

    def test_guarded_weak_call_survives_but_an_ordinary_absolute_zero_does_not(self):
        source = ('.text\n.globl entry\nentry:mov fn_addr(%rip),%rax\ntest %rax,%rax\njz 1f\n'
                  'sub $40,%rsp\ncall opt_fn\nadd $40,%rsp\nret\n1:mov $37,%eax\nret\n'
                  '.data\nfn_addr:.quad opt_fn\n.weak opt_fn\n')
        obj = self.obj('weak', source, 'x86_64-windows-msvc')
        zero = self.obj('zero', '.globl opt_fn\n.set opt_fn,0\n', 'x86_64-windows-msvc')
        ordinary = self.obj('ordinary', '.text\n.globl entry\nentry:call opt_fn\nret\n', 'x86_64-windows-msvc')
        for flavor in ['bald', 'ld.lld', 'lld-link']:
            flags = self.pe_flags(flavor, 0x140000000)
            image, _ = self.compare(flavor, [obj], flags)
            pe = Pe(image)
            self.assertEqual(pe.integer(pe.sections[b'.data'][1], 8), 0)
            obj = self.obj('weak', source.replace('$37', '$38'), 'x86_64-windows-msvc')
            self.compare(flavor, [obj], flags)
            self.compare(flavor, [obj, zero], flags)
            self.compare(flavor, [ordinary, zero], flags, success=False)
            obj = self.obj('weak', source, 'x86_64-windows-msvc')

    def test_a_weak_address_load_must_reach_its_target(self):
        obj = self.obj('weak_load', '.text\n.globl entry\nentry:lea opt_fn(%rip),%rax\nret\n.weak opt_fn\n',
                       'x86_64-windows-msvc')
        for flavor in ['bald', 'ld.lld', 'lld-link']:
            self.compare(flavor, [obj], self.pe_flags(flavor, 0x140000000), success=False)


if __name__ == '__main__':
    Audit.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
