#!/usr/bin/env python3
"""F211/F217/F253 reference matrices; no Windows SDK required.

Usage: python scripts/test-correctness-pe-families.py BALD [unittest options]
"""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld
from script_support import require_gnu_ld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = str(reference_lld('lld-link'))
ARCHES = ('x86_64', 'i686', 'aarch64')


class Families(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-pe-families-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.serial = 0

    def run_tool(self, args, env=None, success=True):
        settings = dict(os.environ, BALD_CACHE='0')
        settings.pop('LINK', None)
        settings.pop('_LINK_', None)
        settings.update(env or {})
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=settings,
                                capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def assemble(self, arch, source, name='input'):
        self.machine = {'x86_64': 'x64', 'i686': 'x86', 'aarch64': 'arm64'}[arch]
        path = self.root / (name + '.s')
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.run_tool(['clang', '--target=' + arch + '-windows-gnu', '-c', path, '-o', obj])
        return obj

    def link(self, driver, objects, flags=(), env=None):
        self.serial += 1
        image = self.root / f'out-{self.serial}.dll'
        command = [driver] if driver == LLD else [driver, '-flavor', 'link']
        self.run_tool([*command, '-lldmingw', '-dll', '-noentry', '-safeseh:no',
                       '-machine:' + self.machine, '-out:' + str(image), *flags, *objects], env=env)
        return image

    def exports(self, image):
        dump = self.run_tool(['llvm-readobj', '--coff-exports', image]).stdout
        return re.findall(r'^  Name: (.*)$', dump, re.M)

    def flags(self, image):
        data = image.read_bytes()
        pe = struct.unpack_from('<I', data, 60)[0]
        at = pe + 24 + struct.unpack_from('<H', data, pe + 20)[0]
        count = struct.unpack_from('<H', data, pe + 6)[0]
        return {data[s:s + 8].rstrip(b'\0'): struct.unpack_from('<I', data, s + 36)[0]
                for s in range(at, at + count * 40, 40)}

    def test_f211_complete_exports_across_names_and_archive_identity(self):
        for arch in ARCHES:
            prefix = '_' if arch == 'i686' else ''
            names = [prefix + s for s in ['user', 'user_cdecl', 'DllMain', 'DllEntryPoint',
                     'DllMainCRTStartup', '__dso_handle', '_fmode', 'environ']]
            names += ['_DllMain@12', '@user_fast@4', '_user_std@4', '__rtti_hidden',
                      '___rtti_visible', '__imp_hidden', '__head_hidden', '_head_visible']
            source = '.text\n' + ''.join(f'.globl "{n}"\n"{n}": ret\n' for n in names)
            obj = self.assemble(arch, source)
            for library, eager in [(None, False), ('libgcc.a', False), ('libgcc.a', True),
                                   ('librenamed.a', False), ('librenamed.a', True)]:
                objects = [obj]
                flags = []
                if library:
                    archive = self.root / library
                    self.run_tool(['llvm-ar', 'rcs', archive, obj])
                    objects = [] if eager else [archive]
                    flags = ['-wholearchive:' + str(archive)] if eager else ['-include:' + prefix + 'user']
                for policy in [[], ['-exclude-symbols:' + prefix + 'user'],
                               ['-export:forced=__dso_handle']]:
                    with self.subTest(arch=arch, library=library, eager=eager, policy=policy):
                        reference = self.exports(self.link(LLD, objects, flags + policy))
                        candidate = self.exports(self.link(BALD, objects, flags + policy))
                        self.assertEqual(candidate, reference)
                        if library != 'libgcc.a' and not policy:
                            self.assertIn('user', candidate)
                        if policy and policy[0].startswith('-export:'):
                            self.assertIn('forced', candidate)

    def test_f217_image_flags_after_grouping_and_merging(self):
        for arch in ARCHES:
            obj = self.assemble(arch, '.text\n.globl entry\nentry: ret\n'
                                '.section .custom,"dr"\n.p2align 4\n.long 7\n'
                                '.section .more,"dw"\n.long 9\n'
                                '.section .comdat,"dr",discard,key\n.globl key\nkey:.long 23\n'
                                '.section .discard,"drn"\n.long 99\n'
                                '.section .drectve,"yn"\n')
            data = bytearray(obj.read_bytes())
            count = struct.unpack_from('<H', data, 2)[0]
            # Valid alignment and TYPE_NO_PAD bookkeeping; test final image
            # permissions independently from object alignment interpretation.
            for at in range(20, 20 + 40 * count, 40):
                old = struct.unpack_from('<I', data, at + 36)[0]
                struct.pack_into('<I', data, at + 36, old | 8)
            obj.write_bytes(data)
            for merge in [[], ['-merge:.custom=.text'], ['-merge:.custom=.more']]:
                with self.subTest(arch=arch, merge=merge):
                    reference = self.flags(self.link(LLD, [obj], merge))
                    candidate = self.flags(self.link(BALD, [obj], merge))
                    self.assertEqual({name: candidate[name] for name in reference}, reference)
                    self.assertNotIn(b'.discard', candidate)
                    self.assertNotIn(b'.drectve', candidate)
                    for flags in candidate.values():
                        self.assertEqual(flags & 0x01f0_1f0f, 0)
                        self.assertNotEqual(flags & 0x4000_0000, 0)

    def test_f211_gnu_user_exclusions_keep_stdcall_and_fastcall_identity(self):
        require_gnu_ld(self)
        for arch in ['x86_64', 'i686']:
            prefix = '_' if arch == 'i686' else ''
            names = [prefix + 'user', '_user_std@4', '@user_fast@4']
            obj = self.assemble(arch, '.text\n' + ''.join(f'.globl "{n}"\n"{n}":ret\n' for n in names))
            for exclusion in ['user', '_user', 'user_std@4', '_user_std@4', '@user_fast@4']:
                with self.subTest(arch=arch, exclusion=exclusion):
                    exports = []
                    for driver in ['ld', BALD]:
                        image = self.root / ('gnu-reference.dll' if driver == 'ld' else 'gnu-candidate.dll')
                        self.run_tool([driver, '-m', 'i386pe' if arch == 'i686' else 'i386pep',
                                       '-shared', '-e', prefix + 'user', '--exclude-symbols=' + exclusion,
                                       obj, '-o', image])
                        exports.append(self.exports(image))
                    self.assertEqual(*exports)

    def test_f217_extended_relocation_bookkeeping_is_not_an_image_flag(self):
        for arch in ARCHES:
            pointer = '.long' if arch == 'i686' else '.quad'
            obj = self.assemble(arch, '.text\n.globl entry\nentry:ret\n'
                                '.section .custom,"dr"\n.rept 65536\n'
                                + pointer + ' entry\n.endr\n')
            for driver in [LLD, BALD]:
                for merge in [[], ['-merge:.custom=.text']]:
                    with self.subTest(arch=arch, driver=driver, merge=merge):
                        for flags in self.flags(self.link(driver, [obj], merge)).values():
                            self.assertEqual(flags & 0x01f0_1f0f, 0)

    def test_f253_environment_response_and_explicit_flavor_precedence(self):
        for arch in ARCHES:
            obj = self.assemble(arch, '.text\n.globl entry\nentry: ret\n')
            early = self.root / 'early options.rsp'
            late = self.root / 'late options.rsp'
            early.write_text('/subsystem:windows /stack:0x100000')
            late.write_text('/subsystem:console /stack:0x300000')
            for variables in [
                {'LINK': '/subsystem:windows /stack:0x100000',
                 '_LINK_': '/subsystem:console /stack:0x300000'},
                {'LINK': '"@' + str(early) + '"', '_LINK_': '"@' + str(late) + '"'},
            ]:
                with self.subTest(arch=arch, variables=variables):
                    for driver in (LLD, BALD):
                        image = self.link(driver, [obj], ['/subsystem:windows', '/stack:0x200000'], variables)
                        data = image.read_bytes()
                        opt = struct.unpack_from('<I', data, 60)[0] + 24
                        self.assertEqual(struct.unpack_from('<H', data, opt + 68)[0], 2)
                        width = 4 if arch == 'i686' else 8
                        self.assertEqual(int.from_bytes(data[opt + 72:opt + 72 + width], 'little'), 0x200000)

    def test_f253_command_line_output_follows_nested_environment(self):
        obj = self.assemble('x86_64', '.text\n.globl entry\nentry:ret\n')
        (self.root / 'inner.rsp').write_text('/out:"late output.dll" /subsystem:console')
        (self.root / 'outer.rsp').write_text('@inner.rsp')
        self.run_tool([BALD, '-flavor', 'link', '/dll', '/noentry', obj,
                       '/out:command-line.dll', '/subsystem:windows'],
                      env={'LINK': '/out:"early output.dll"', '_LINK_': '@outer.rsp'})
        self.assertFalse((self.root / 'late output.dll').exists())
        self.assertFalse((self.root / 'early output.dll').exists())
        self.assertTrue((self.root / 'command-line.dll').is_file())

    def test_f253_pe_environment_channels_do_not_change_gnu_links(self):
        source = self.root / 'elf.s'
        source.write_text('.text\n.globl _start\n_start:ret\n')
        obj = source.with_suffix('.o')
        self.run_tool(['clang', '-target', 'x86_64-linux-gnu', '-c', source, '-o', obj])
        image = self.root / 'elf'
        self.run_tool([BALD, '--no-fork', obj, '-o', image])
        before = image.read_bytes()
        self.run_tool([BALD, '--no-fork', obj, '-o', image],
                      env={'LINK': '@missing-should-not-be-opened', '_LINK_': '/unsupported-pe-option'})
        self.assertEqual(before, image.read_bytes())


if __name__ == '__main__':
    unittest.main()
