#!/usr/bin/env -S uv run --managed-python --script
"""Ten PE/COFF regressions: real objects, final images and PDB addresses.

Requires clang and llvm-pdbutil. Passing a baseline binary is useful for
proving sensitivity: every test fails on fad91adda. No Windows runtime needed.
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
        pe = u32(self.data, 0x3c)
        self.optional = pe + 24
        self.entry = u32(self.data, self.optional + 16)
        self.base = (struct.unpack_from('<Q', self.data, self.optional + 24)[0]
                     if u16(self.data, self.optional) == 0x20b
                     else u32(self.data, self.optional + 28))
        self.sections = {}
        at = self.optional + u16(self.data, pe + 20)
        for index in range(u16(self.data, pe + 6)):
            header = at + 40 * index
            name = self.data[header:header + 8].rstrip(b'\0')
            size, rva, raw, offset = struct.unpack_from('<IIII', self.data, header + 8)
            self.sections[name] = (index + 1, rva, size, raw, offset)

    def section(self, name):
        _, _, size, raw, at = self.sections[name]
        return self.data[at:at + min(raw, size)]

    def at_rva(self, rva):
        for _, start, size, raw, at in self.sections.values():
            if start <= rva < start + min(size, raw):
                return at + rva - start
        raise AssertionError(f'unmapped RVA {rva:#x}')


class Linking(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix='bald-pe-regressions-')
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')

    def run_tool(self, args, success=True, env=None):
        result = subprocess.run([str(arg) for arg in args], cwd=self.directory,
                                env=env or self.env, capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def cc(self, name, text, arch='x86_64'):
        source = self.directory / (name + '.s')
        source.write_text(text)
        obj = source.with_suffix('.obj')
        self.run_tool(['clang', '-target', arch + '-pc-windows-msvc', '-c', source, '-o', obj])
        return obj

    def link(self, name, objects, *flags, success=True, cache=False, threads=1):
        output = self.directory / (name + '.exe')
        result = self.run_tool([BINARY, '--no-fork', f'--threads={threads}', '/entry:entry',
                                '/subsystem:console', '/nodefaultlib', '/safeseh:no',
                                '/out:' + str(output), *flags, *objects], success,
                               dict(self.env, BALD_CACHE=str(output) + '.cache') if cache else None)
        return Image(output) if success else result

    @staticmethod
    def raw_section(obj, name):
        data = bytearray(obj.read_bytes())
        for index in range(u16(data, 2)):
            at = 20 + 40 * index
            if data[at:at + 8].rstrip(b'\0') == name:
                return data, u32(data, at + 20)
        raise AssertionError(name)

    def test_absolute_section_sentinel_includes_generated_relocations(self):
        for arch in ARCHES:
            pre, word = ('_', '.long') if arch == 'i686' else ('', '.quad')
            obj = self.cc('sentinel-' + arch, f'.text\n.globl {pre}entry\n{pre}entry:ret\n'
                          f'.data\n{word} {pre}entry\n.secidx absolute\n', arch)
            absolute = self.cc('absolute-' + arch, '.globl absolute\n.set absolute,42\n', arch)
            for flags in [(), ('/build-id',), ('/incremental',),
                          *([('/fixed',)] if arch != 'aarch64' else [])]:
                with self.subTest(arch=arch, flags=flags):
                    image = self.link('sentinel', [obj, absolute], *flags)
                    width = 4 if pre else 8
                    self.assertEqual(u16(image.section(b'.data'), width), len(image.sections) + 1)
            if arch == 'x86_64':
                large = self.cc('large', '.section .blob,"dr"\n.space 8388608\n')
                image = self.link('large', [obj, absolute, large], threads=8)
                self.assertEqual(u16(image.section(b'.data'), 8), len(image.sections) + 1)
            for _ in range(2):
                image = self.link('cached-sentinel', [obj, absolute], '/incremental', cache=True)
                self.assertEqual(u16(image.section(b'.data'), 4 if pre else 8), len(image.sections) + 1)

    def test_arm64_relative_relocation_accepts_absolute_targets(self):
        obj = self.cc('relative', '.text\n.globl entry\nentry:ret\n.data\n.long absolute-.\n', 'aarch64')
        absolute = self.cc('absolute', '.globl absolute\n.set absolute,42\n', 'aarch64')
        for flags in [(), ('/incremental',)]:
            image = self.link('relative', [obj, absolute], *flags)
            site = image.sections[b'.data'][1]
            self.assertEqual(u32(image.section(b'.data'), 0), (42 - image.base - site) & 0xffffffff)

    def test_entry_accepts_absolute_symbols_and_import_thunks(self):
        for arch in ARCHES:
            pre = '_' if arch == 'i686' else ''
            obj = self.cc('entry-' + arch, f'.text\nret\n.globl {pre}entry\n.set {pre}entry,0x10001000\n', arch)
            image = self.link('entry', [obj], '/base:0x10000000')
            self.assertEqual(image.entry, 0x1000)
            # The same root resolver must select and address a code import.
            provider = self.cc('provider-' + arch, f'.text\n.globl {pre}entry\n{pre}entry:ret\n', arch)
            self.run_tool([reference_lld('lld-link'), '/dll', '/noentry', '/nodefaultlib', '/safeseh:no', '/export:entry',
                           '/out:provider.dll', '/implib:provider.lib', provider])
            machine = {'x86_64': 'x64', 'i686': 'x86', 'aarch64': 'arm64'}[arch]
            image = self.link('import-entry', [self.directory / 'provider.lib'], '/machine:' + machine)
            self.assertEqual(image.entry, image.sections[b'.text'][1])

    def test_section_addends_wrap_as_unsigned_sixteen_bit_fields(self):
        for arch in ARCHES:
            pre = '_' if arch == 'i686' else ''
            obj = self.cc('section-' + arch, f'.text\n.globl {pre}entry\n{pre}entry:ret\n.data\n.secidx {pre}entry\n', arch)
            for addend in [0x8000, 0xffff, 0x7fff]:
                data, at = self.raw_section(obj, b'.data')
                struct.pack_into('<H', data, at, addend)
                obj.write_bytes(data)
                image = self.link('section', [obj])
                self.assertEqual(u16(image.section(b'.data'), 0),
                                 (image.sections[b'.text'][0] + addend) & 0xffff)

    def test_pdb_section_relative_addends_wrap_at_thirty_two_bits(self):
        for arch in ARCHES:
            pre = '_' if arch == 'i686' else ''
            obj = self.cc('debug-' + arch, f'.text\n.globl {pre}entry\n{pre}entry:ret\n'
                          '.section .debug$S,"dr"\n.long 4\n.long 0xf1,16\n.short 14,0x110d\n.long 0x74\n'
                          f'.secrel32 {pre}entry\n.secidx {pre}entry\n.asciz "x"\n', arch)
            data, at = self.raw_section(obj, b'.debug$S')
            struct.pack_into('<I', data, at + 20, 0xffffffff)
            struct.pack_into('<H', data, at + 24, 0x8000)
            obj.write_bytes(data)
            self.link('debug', [obj], '/debug:full', '/pdb:debug.pdb')
            dump = self.run_tool(['llvm-pdbutil', 'dump', '-globals', 'debug.pdb']).stdout
            self.assertRegex(dump, r'addr = 32769:4294967295')

    def test_missing_symbol_sections_are_diagnosed_before_ordering(self):
        obj = self.cc('bad', '.text\n.globl entry\nentry:ret\n.globl __DELAY_IMPORT_DESCRIPTOR_x\n__DELAY_IMPORT_DESCRIPTOR_x:ret\n')
        data = bytearray(obj.read_bytes())
        struct.pack_into('<h', data, u32(data, 8) + (u32(data, 12) - 1) * 18 + 12, 100)
        obj.write_bytes(data)
        for flags in [(), ('/opt:noref',)]:
            output = self.directory / 'bad.exe'
            output.write_bytes(b'previous output')
            result = self.link('bad', [obj], *flags, success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('names section 100', result.stderr)
            self.assertNotIn('panicked', result.stderr)
            self.assertEqual(output.read_bytes(), b'previous output')

    def test_long_associative_comdat_chains_do_not_use_the_stack(self):
        count = 100000
        code = 56 + 40 * count
        symbols = code + 1
        data = bytearray(symbols + 20 * (2 * count + 1) + 4)
        struct.pack_into('<HHHH', data, 0, 0, 0xffff, 2, 0x8664)
        data[12:28] = bytes.fromhex('c7a1bad1eebaa94baf20faf66aa4dcb8')
        struct.pack_into('<III', data, 44, count, symbols, 2 * count + 1)
        for index in range(count):
            at = 56 + 40 * index
            data[at:at + 5] = b'.text'
            struct.pack_into('<I', data, at + 36, 0x60101020)
            at = symbols + 40 * index
            data[at:at + 5] = b'.text'
            struct.pack_into('<I', data, at + 12, index + 1)
            data[at + 18:at + 20] = bytes([3, 1])
            if index + 1 < count:
                parent = index + 2
                struct.pack_into('<H', data, at + 32, parent & 65535)
                struct.pack_into('<H', data, at + 36, parent >> 16)
                data[at + 34] = 5
            else:
                data[at + 34] = 2
        at = symbols + 40 * count
        data[at:at + 5] = b'entry'
        struct.pack_into('<I', data, at + 12, count)
        data[at + 18] = 2
        # Give the entry's section an actual contribution to the image.
        struct.pack_into('<II', data, 56 + 40 * (count - 1) + 16, 1, code)
        data[code] = 0xc3
        struct.pack_into('<I', data, len(data) - 4, 4)
        obj = self.directory / 'deep.obj'
        obj.write_bytes(data)
        self.link('deep', [obj], '/opt:noref', threads=8)
        # A long back edge still diagnoses a cycle instead of hanging.
        at = symbols + 40 * (count - 1)
        data[at + 34] = 5
        struct.pack_into('<H', data, at + 32, 1)
        obj.write_bytes(data)
        result = self.link('cycle', [obj], '/opt:noref', success=False, threads=8)
        self.assertIn('COMDAT cycle', result.stderr)

    def test_partial_exception_records_are_rejected(self):
        for arch in ('x86_64', 'aarch64'):
            for size in [1, 7, 13]:
                obj = self.cc('pdata-' + arch, '.text\n.globl entry\nentry:ret\n'
                              f'.section .pdata,"dr"\n.space {size}\n', arch)
                output = self.directory / 'pdata.exe'
                output.write_bytes(b'previous output')
                result = self.link('pdata', [obj], success=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('not a multiple', result.stderr)
                self.assertEqual(output.read_bytes(), b'previous output')

    def test_subpage_alignment_keeps_raw_file_offsets_equal_to_rvas(self):
        for arch in ARCHES:
            pre, word = ('_', '.long') if arch == 'i686' else ('', '.quad')
            obj = self.cc('low-' + arch, f'.text\n.globl {pre}entry\n{pre}entry:ret\n'
                          f'.data\n{word} {pre}entry\n.bss\n.space 0x2000\n', arch)
            image = self.link('low', [obj], '/align:512', '/filealign:512')
            for name, (_, rva, _, raw, at) in image.sections.items():
                if raw:
                    self.assertEqual(at, rva, name)
            reloc = image.sections[b'.reloc']
            # LLD-style layouts may merge zero fill into .data's virtual tail.
            start = image.sections[b'.bss'][1] if b'.bss' in image.sections else image.sections[b'.data'][1] + (4 if arch == 'i686' else 8)
            self.assertEqual(image.data[start:reloc[1]], bytes(reloc[1] - start))

    def test_exact_absolute_export_precedes_cpp_mangling(self):
        def export_rva(image):
            directory = u32(image.data, image.optional + 112)
            table = image.at_rva(directory)
            eat = image.at_rva(u32(image.data, table + 28))
            return u32(image.data, eat)

        for base, absolute in [(0x10000000, 0x1000002a), (0, 0xffffffff)]:
            with self.subTest(base=base, absolute=absolute):
                obj = self.cc('exports', '.text\n.globl entry\nentry:ret\n.globl "?foo@@YAHXZ"\n'
                              f'"?foo@@YAHXZ":ret\n.globl foo\n.set foo,{absolute}\n')
                flags = ['/export:foo', f'/base:{base:#x}']
                image = self.link('exports', [obj], *flags)
                self.run_tool([reference_lld('lld-link'), '/entry:entry', '/subsystem:console',
                               '/nodefaultlib', '/out:reference.exe', *flags, obj])
                reference = Image(self.directory / 'reference.exe')
                # The exact absolute wins over the C++ name, including the
                # largest representable export RVA. PE32+ must not wrap it.
                self.assertEqual(export_rva(reference), absolute - base)
                self.assertEqual(export_rva(image), export_rva(reference))

        obj = self.cc('underflow', '.text\n.globl entry\nentry:ret\n.globl "?foo@@YAHXZ"\n'
                      '"?foo@@YAHXZ":ret\n.globl foo\n.set foo,42\n')
        result = self.link('underflow', [obj], '/export:foo', success=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('foo', result.stderr)
        self.assertIn('32-bit RVA', result.stderr)


if __name__ == '__main__':
    unittest.main()
