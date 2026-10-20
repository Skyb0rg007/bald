#!/usr/bin/env python3
"""PE/COFF regressions found after a14481251. Requires clang and LLVM tools.

Every test fails against unmodified 5c997db7f. Run with a linker binary as
the first argument. Tests inspect real linked images and PDBs on any host.
"""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = str(Path(sys.argv.pop(1)).resolve())
ARCHES = ('x86_64', 'i686', 'aarch64')


def u16(data, at):
    return struct.unpack_from('<H', data, at)[0]


def u32(data, at):
    return struct.unpack_from('<I', data, at)[0]


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        pe = u32(self.data, 60)
        opt = pe + 24
        self.entry = u32(self.data, opt + 16)
        self.pe32 = u16(self.data, opt) == 0x10b
        self.base = (u32(self.data, opt + 28) if self.pe32
                     else struct.unpack_from('<Q', self.data, opt + 24)[0])
        self.directories = opt + (96 if self.pe32 else 112)
        self.sections = {}
        for i in range(u16(self.data, pe + 6)):
            at = opt + u16(self.data, pe + 20) + i * 40
            name = self.data[at:at + 8].rstrip(b'\0')
            size, rva, raw, offset = struct.unpack_from('<IIII', self.data, at + 8)
            self.sections[name] = (rva, size, raw, offset)

    def at(self, rva):
        for start, size, raw, offset in self.sections.values():
            if start <= rva < start + min(size, raw):
                return offset + rva - start
        raise AssertionError(f'unmapped RVA {rva:#x}')

    def section(self, name):
        _, size, raw, offset = self.sections[name]
        return self.data[offset:offset + min(size, raw)]


class Linking(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-pe-coff-audit-')
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')

    def tool(self, args, success=True):
        result = subprocess.run([str(a) for a in args], cwd=self.directory,
                                env=self.env, capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def cc(self, name, source, arch='x86_64'):
        path = self.directory / (name + '.s')
        path.write_text(source)
        obj = path.with_suffix('.obj')
        self.tool(['clang', '-target', arch + '-pc-windows-msvc', '-c', path, '-o', obj])
        return obj

    def entry(self, arch='x86_64', extra=''):
        prefix = '_' if arch == 'i686' else ''
        return self.cc('entry-' + arch,
                       f'.text\n.globl {prefix}entry\n{prefix}entry:ret\n' + extra, arch)

    def link(self, name, objects, *flags, success=True, binary=BINARY):
        output = self.directory / (name + '.exe')
        result = self.tool([binary, '/entry:entry', '/subsystem:console', '/safeseh:no',
                            '/out:' + str(output), *flags, *objects], success)
        return (Image(output), result) if success else result

    def test_order_diagnostics_use_the_same_i386_names_as_layout(self):
        for arch in ('i686', 'x86_64'):
            prefix = '_' if arch == 'i686' else ''
            names = [prefix + 'foo', prefix + 'bar', '@fast@4', '?cpp@@YAXXZ', 'vec@@4']
            source = ''.join(f'.section .text,"xr",discard,"{name}"\n'
                             f'.globl "{name}"\n"{name}":mov ${i + 10},%eax\nret\n'
                             for i, name in enumerate(names))
            obj = self.entry(arch, source)
            order = self.directory / 'order.txt'
            order.write_text('bar\nfoo\n@fast@4\n?cpp@@YAXXZ\nvec@@4\nabsent\n')
            for mingw in (False, True):
                for binary in (BINARY, reference_lld('lld-link')):
                    flags = ['/lldmingw'] if mingw else []
                    image, result = self.link('ordered', [obj], '/opt:noref,noicf', '/order:@' + str(order),
                                              *flags, binary=binary)
                    self.assertEqual(image.section(b'.text')[:6], b'\xb8\x0b\0\0\0\xc3')
                    self.assertEqual(result.stderr.lower().count('lnk4037'), 1, result.stderr)
                    self.assertIn('absent', result.stderr)

    def test_i386_pdata_is_not_an_x64_exception_table(self):
        for payload in (b'\x55' * 4, struct.pack('<6I', 9, 1, 2, 3, 4, 5)):
            size = len(payload)
            data = ','.join(str(b) for b in payload)
            obj = self.entry('i686', f'.section .pdata,"dr"\n.byte {data}\n')
            for binary in (BINARY, reference_lld('lld-link')):
                image, _ = self.link('pdata', [obj], binary=binary)
                self.assertEqual(image.section(b'.pdata'), payload)
                self.assertEqual(struct.unpack_from('<II', image.data, image.directories + 24),
                                 (image.sections[b'.pdata'][0], size))

    def test_arm64_branch_addends_reserve_thunks(self):
        for instruction, bits in ((0x94000000, 26), (0x54000000, 19), (0x36000000, 14)):
            obj = self.cc('branch', '.text\n.globl entry\nentry:bl target\nret\n'
                          '.section .text$target,"xr"\n.globl target\ntarget:ret\n', 'aarch64')
            data = bytearray(obj.read_bytes())
            at = u32(data, 40)
            # The largest positive immediate fits the field by itself; adding
            # target's final position puts the destination just outside reach.
            lsb = 0 if bits == 26 else 5
            struct.pack_into('<I', data, at, instruction | (((1 << (bits - 1)) - 1) << lsb))
            rel = u32(data, 44)
            struct.pack_into('<H', data, rel + 8, {26: 3, 19: 15, 14: 16}[bits])
            obj.write_bytes(data)
            for flags in ((), ('/incremental',)):
                image, _ = self.link('branch', [obj], *flags)
                text = image.section(b'.text')
                word = u32(text, 0)
                immediate = (word >> lsb) & ((1 << bits) - 1)
                if immediate >> (bits - 1):
                    immediate -= 1 << bits
                thunk = immediate * 4
                self.assertGreaterEqual(thunk, 8)
                self.assertEqual(u32(text, thunk + 8), 0xd61f0200)  # br x16

    def test_local_absolute_weak_fallback_resolves_other_objects(self):
        for arch in ARCHES:
            provider = self.cc('weak-' + arch, '.weak foo\n.set foo,42\n', arch)
            data = bytearray(provider.read_bytes())
            symbols = u32(data, 8)
            for i in range(u32(data, 12)):
                at = symbols + i * 18
                if data[at + 16] == 105:
                    fallback = u32(data, at + 18)
                    data[symbols + fallback * 18 + 16] = 3  # object-local fallback
                    break
            else:
                self.fail('assembler emitted no weak external')
            provider.write_bytes(data)
            word = '.long' if arch == 'i686' else '.quad'
            obj = self.entry(arch, f'.data\n{word} foo\n')
            for binary in (BINARY, reference_lld('lld-link')):
                image, _ = self.link('weak', [obj, provider], '/include:foo', binary=binary)
                self.assertEqual(int.from_bytes(image.section(b'.data'), 'little'), 42)

    def test_default_library_prefers_the_working_directory(self):
        search = self.directory / 'search'
        search.mkdir()
        for directory, value in ((self.directory, 33), (search, 11)):
            obj = self.cc('provider-' + str(value),
                          f'.text\n.globl foo\nfoo:mov ${value},%eax\nret\n')
            self.tool(['llvm-lib', '/out:' + str(directory / 'choice.lib'), obj])
        obj = self.entry(extra='.text\ncall foo\n.section .drectve,"yn"\n'
                               '.ascii " /defaultlib:choice"\n')
        for binary in (BINARY, reference_lld('lld-link')):
            image, _ = self.link('search', [obj], '/libpath:' + str(search), binary=binary)
            self.assertIn(b'\xb8\x21\0\0\0\xc3', image.section(b'.text'))
            self.assertNotIn(b'\xb8\x0b\0\0\0\xc3', image.section(b'.text'))

    def test_force_unresolved_exports_define_missing_roots(self):
        obj = self.entry()
        for binary in (BINARY, reference_lld('lld-link')):
            image, result = self.link('export', [obj], '/force:unresolved',
                                      '/export:missing', binary=binary)
            self.assertIn('undefined symbol', result.stderr)
            export = image.at(u32(image.data, image.directories))
            eat = image.at(u32(image.data, export + 28))
            self.assertEqual(u32(image.data, eat), -image.base & 0xffffffff)

    def test_force_unresolved_entry_uses_the_zero_absolute(self):
        for arch in ARCHES:
            obj = self.entry(arch)
            for binary in (BINARY, reference_lld('lld-link')):
                image, result = self.link('entry', [obj], '/entry:missing',
                                          '/force:unresolved', binary=binary)
                self.assertIn('undefined symbol', result.stderr)
                self.assertEqual(image.entry, -image.base & 0xffffffff)

    def test_bsd_archives_extract_named_members(self):
        obj = self.entry(extra='.text\ncall foo\n')
        provider = self.cc('a-long-member-name', '.text\n.globl foo\nfoo:mov $73,%eax\nret\n')
        for format_name in ('bsd', 'darwin'):
            library = self.directory / (format_name + '.lib')
            self.tool(['llvm-ar', '--format=' + format_name, 'rcs', library, provider])
            for binary in (BINARY, reference_lld('lld-link')):
                image, _ = self.link('archive', [obj, library], binary=binary)
                self.assertIn(b'\xb8\x49\0\0\0\xc3', image.section(b'.text'))

    def test_import_only_pdb_keeps_import_publics(self):
        obj = self.cc('provider', '.text\n.globl api\napi:ret\n')
        self.tool([reference_lld('lld-link'), '/dll', '/noentry', '/export:api',
                   '/out:provider.dll', '/implib:provider.lib', obj])
        for binary in (BINARY, reference_lld('lld-link')):
            self.link('import', [self.directory / 'provider.lib'], '/machine:x64', '/entry:api',
                      '/debug:full', '/pdb:import.pdb', binary=binary)
            dump = self.tool(['llvm-pdbutil', 'dump', '-publics', 'import.pdb']).stdout
            for name in ('`api`', '`__imp_api`'):
                self.assertIn(name, dump)

    def test_force_multiple_warns_of_conflicting_absolute_values(self):
        obj = self.entry(extra='.data\n.quad foo\n')
        providers = [self.cc('abs-' + str(value), f'.globl foo\n.set foo,{value}\n')
                     for value in (42, 43)]
        for binary in (BINARY, reference_lld('lld-link')):
            image, result = self.link('duplicate', [obj, *providers], '/force:multiple', binary=binary)
            self.assertIn('duplicate', result.stderr)
            self.assertIn('foo', result.stderr)
            self.assertEqual(struct.unpack_from('<Q', image.section(b'.data'))[0], 42)

    def test_tls_directory_cannot_overwrite_the_next_contribution(self):
        # LLD also accepts this malformed directory. Check storage bounds and
        # failure atomicity directly; it must not patch the following bytes.
        for arch in ARCHES:
            tls = '__tls_used' if arch == 'i686' else '_tls_used'
            obj = self.entry(arch, f'.section .rdata$A,"dr"\n.globl {tls}\n{tls}:.long 0\n'
                             '.section .rdata$B,"dr"\n.space 64,0x77\n'
                             '.section .tls$,"dw"\n.byte 0\n')
            output = self.directory / 'tls.exe'
            output.write_bytes(b'previous image')
            result = self.link('tls', [obj], success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('TLS directory', result.stderr)
            self.assertNotIn('panicked', result.stderr)
            self.assertEqual(output.read_bytes(), b'previous image')


if __name__ == '__main__':
    unittest.main()
