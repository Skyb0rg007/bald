#!/usr/bin/env python3
"""PE/COFF regressions found after a14481251.

Requires clang, LLVM tools, and an LTO-enabled Bald build (the default).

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
        # These fixtures require lld-link semantics regardless of the executable's name.
        driver = ['-flavor', 'link'] if binary == BINARY else []
        result = self.tool([binary, *driver, '/entry:entry', '/subsystem:console', '/safeseh:no',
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

    def bitcode(self, name, source, arch, mode, language='c'):
        path = self.directory / (name + '.' + language)
        path.write_text(source)
        obj = path.with_suffix('.bc')
        self.tool(['clang', '-target', arch + '-pc-windows-msvc', mode,
                   '-O2', '-c', path, '-o', obj])
        return obj

    def exported_code(self, image, size=6):
        export = image.at(u32(image.data, image.directories))
        self.assertEqual(u32(image.data, export + 20), 1)
        eat = image.at(u32(image.data, export + 28))
        at = image.at(u32(image.data, eat))
        return image.data[at:at + size]

    def test_lto_force_multiple_keeps_the_first_strong_definition(self):
        for arch in ('i686', 'x86_64'):
            entry = self.entry(arch)
            for mode in ('-flto', '-flto=thin'):
                providers = [self.bitcode('provider-' + str(value),
                                         f'int foo(void){{return {value};}}', arch, mode)
                             for value in (31, 73)]
                for binary in (BINARY, reference_lld('lld-link')):
                    result = self.link('duplicate-ir', [entry, *providers],
                                       '/export:foo', success=False, binary=binary)
                    self.assertNotEqual(result.returncode, 0, result.stderr)
                    self.assertIn('duplicate', result.stderr)
                    for objects, value in ((providers, 31), (providers[::-1], 73)):
                        image, result = self.link('duplicate-ir', [entry, *objects],
                                                  '/export:foo', '/force:multiple',
                                                  binary=binary)
                        self.assertIn('duplicate', result.stderr)
                        self.assertEqual(self.exported_code(image),
                                         b'\xb8' + struct.pack('<I', value) + b'\xc3')

    def test_lto_exports_keep_decorated_definitions(self):
        for arch in ARCHES:
            entry = self.entry(arch)
            conventions = ('', '__stdcall', '__fastcall', '__vectorcall') if arch == 'i686' else ('',)
            for mode in ('-flto', '-flto=thin'):
                for convention in conventions:
                    for route in ('command', 'def', 'directive', 'archive'):
                        with self.subTest(arch=arch, mode=mode, convention=convention, route=route):
                            # A .drectve export already names its COFF symbol.
                            target = ('?foo@@YAHXZ' if convention == '' else
                                      {'__stdcall': '_foo@0', '__fastcall': '@foo@0',
                                       '__vectorcall': 'foo@@0'}[convention])
                            pragma = f'#pragma comment(linker,"/export:{target}")\n' if route == 'directive' else ''
                            language = 'cpp' if convention == '' else 'c'
                            obj = self.bitcode('exported', pragma +
                                               f'int {convention} foo(void){{return 37;}}',
                                               arch, mode, language)
                            flags = []
                            if route == 'def':
                                definition = self.directory / 'exports.def'
                                definition.write_text('EXPORTS\n  foo\n')
                                flags.append('/def:' + str(definition))
                            elif route != 'directive':
                                flags.append('/export:foo')
                            if route == 'archive':
                                library = self.directory / 'exported.lib'
                                library.unlink(missing_ok=True)
                                self.tool(['llvm-ar', 'rcs', library, obj])
                                obj = library
                            for binary in (BINARY, reference_lld('lld-link')):
                                image, _ = self.link('export-ir', [entry, obj], *flags, binary=binary)
                                expected = (b'\xa0\x04\x80\x52\xc0\x03\x5f\xd6'
                                            if arch == 'aarch64' else b'\xb8\x25\0\0\0\xc3')
                                self.assertEqual(self.exported_code(image, len(expected)), expected)

    def test_hot_fixed_sections_leave_with_unneeded_archive_members(self):
        for arch in ARCHES:
            for section in ('.CRT$XCU', '.tls$M', '.ctors', '.rdata'):
                for role in ('associative', 'discard'):
                    with self.subTest(arch=arch, section=section, role=role):
                        self.fixed_archive_case(arch, section, role)

    def fixed_archive_case(self, arch, section, role):
        prefix = '_' if arch == 'i686' else ''
        word = '.long' if arch == 'i686' else '.quad'
        case = arch + section.replace('$', '-') + '-' + role
        cache = self.directory / ('cache-' + case)
        self.env['BALD_CACHE'] = str(cache)
        entry = self.entry(arch, f'.data\n{word} {prefix}foo\n')
        library = self.directory / ('initializers-' + case + '.lib')
        flags = ('--no-fork', '--stats', '/incremental', '/opt:noref,noicf')
        output_section = section.split('$')[0].encode()
        leader = 'anchor' if role == 'associative' else 'init_table'
        for value in (41, 42):
            body = f'mov w0,#{value}\nret' if arch == 'aarch64' else f'mov ${value},%eax\nret'
            obj = self.cc('initializer-' + arch,
                          '.text\n'
                          f'.globl {prefix}foo\n{prefix}foo:{body}\n'
                          '.text\ninit:ret\n'
                          '.section .data,"dw",discard,anchor\n.globl anchor\nanchor:.long 0\n'
                          f'.section {section},"dr",{role},{leader}\n'
                          + ('.globl init_table\ninit_table:\n' if role == 'discard' else '')
                          + f'{word} init\n', arch)
            library.unlink(missing_ok=True)
            self.tool(['llvm-ar', 'rcs', library, obj])
            image, log = self.link('incremental-' + case, [entry, library], *flags)
            if value == 42 and 'patch-link:' not in log.stderr:
                self.assertIn(obj.name, Path(str(cache) + '.pe-hot').read_text())
            self.assertIn(output_section, image.sections)
        # The first edit either reconstructs a detail from cold runs, or
        # records the member as hot in a full link. Both compact COMDAT keys.
        entry = self.entry(arch)
        image, result = self.link('incremental-' + case, [entry, library], *flags)
        self.env['BALD_CACHE'] = '0'
        fresh, _ = self.link('cold-' + case, [entry, library])
        self.env['BALD_CACHE'] = str(cache)
        self.assertNotIn(output_section, fresh.sections)
        if section == '.rdata':
            # Ordinary unused COMDAT data can stay without observable effects.
            self.assertIn('patch-link:', result.stderr)
        else:
            self.assertNotIn(output_section, image.sections, result.stderr)
        self.assertIn('null-link:', self.link('incremental-' + case,
                                             [entry, library], *flags)[1].stderr)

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
