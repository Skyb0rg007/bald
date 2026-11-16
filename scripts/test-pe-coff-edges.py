#!/usr/bin/env python3
"""PE/COFF edge cases independently reproduced on main at 384db52c8.

Run with the production linker as the first argument. All fifteen tests fail
on that baseline; checks use real COFF files, image bytes and PDB records.
A system GNU ld with PE emulations suffices for the GNU comparisons.
"""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = str(Path(sys.argv.pop(1)).resolve())
ARCHES = ('x86_64', 'i686', 'aarch64')
MACHINES = dict(zip(ARCHES, (0x8664, 0x14c, 0xaa64)))


def u16(data, at=0):
    return struct.unpack_from('<H', data, at)[0]


def u32(data, at=0):
    return struct.unpack_from('<I', data, at)[0]


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        pe = u32(self.data, 60)
        opt = pe + 24
        self.width = 4 if u16(self.data, opt) == 0x10b else 8
        self.base = int.from_bytes(self.data[opt + (28 if self.width == 4 else 24):
                                             opt + 32], 'little')
        self.entry = u32(self.data, opt + 16)
        self.dd = opt + (96 if self.width == 4 else 112)
        self.sections = {}
        for i in range(u16(self.data, pe + 6)):
            at = opt + u16(self.data, pe + 20) + i * 40
            size, rva, raw, offset = struct.unpack_from('<IIII', self.data, at + 8)
            self.sections[self.data[at:at + 8].rstrip(b'\0')] = (i + 1, rva, size, raw, offset)

    def at(self, rva):
        for _, start, size, raw, offset in self.sections.values():
            if start <= rva < start + min(size, raw):
                return offset + rva - start
        raise AssertionError(f'unmapped RVA {rva:#x}')

    def bytes(self, rva, size):
        at = self.at(rva)
        return self.data[at:at + size]

    def section(self, name):
        _, rva, size, _, _ = self.sections[name]
        return self.bytes(rva, size)

    def coordinate(self, rva):
        for number, start, size, _, _ in self.sections.values():
            if start <= rva < start + size:
                return number, rva - start
        raise AssertionError(f'no section for {rva:#x}')

    def directory(self, index):
        return struct.unpack_from('<II', self.data, self.dd + index * 8)

    def imports(self):
        rva, _ = self.directory(1)
        result = []
        if rva:
            for i in range(64):
                fields = struct.unpack('<5I', self.bytes(rva + i * 20, 20))
                if fields == (0, 0, 0, 0, 0):
                    return result
                result.append((fields[0], fields[3], fields[4]))
            raise AssertionError('unterminated import directory')
        return result


class Edges(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-pe-coff-edges-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')

    def tool(self, args, success=True):
        r = subprocess.run([str(a) for a in args], cwd=self.root, env=self.env,
                           capture_output=True, text=True, timeout=120)
        if success:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def cc(self, name, source, arch='x86_64'):
        p = self.root / (name + '.s')
        p.write_text(source)
        self.tool(['clang', '-target', arch + '-windows-msvc', '-c', p, '-o', p.with_suffix('.obj')])
        return p.with_suffix('.obj')

    def entry(self, arch='x86_64', extra=''):
        pre = '_' if arch == 'i686' else ''
        return self.cc('entry-' + arch, f'.text\n.globl {pre}entry\n{pre}entry:ret\n' + extra, arch)

    def imp(self, name='api', dll='sample.dll', arch='x86_64', kind=0):
        names = (name + '\0' + dll + '\0').encode()
        obj = self.root / (dll + '-' + name.replace('@', '_') + '.obj')
        obj.write_bytes(struct.pack('<HHHHIIHH', 0, 65535, 0, MACHINES[arch], 0, len(names), 0, 4 | kind) + names)
        lib = obj.with_suffix('.lib')
        self.tool(['llvm-ar', 'rcs', lib, obj])
        return lib

    def link(self, name, objects, *flags, binary=BINARY, success=True):
        out = self.root / (name + '.exe')
        # These fixtures require lld-link semantics regardless of the executable's name.
        driver = ['-flavor', 'link'] if binary == BINARY else []
        r = self.tool([binary, *driver, '/entry:entry', '/subsystem:console', '/safeseh:no',
                       '/out:' + str(out), *flags, *objects], success)
        self.link_log = r.stderr
        return Image(out) if success else r

    def gnu_linker(self, *emulations):
        configured = (os.environ.get('BALD_REFERENCE_PE_GNU_LD') or
                      os.environ.get('BALD_REFERENCE_PE_GNU'))
        candidates = ([configured] if configured else
                      [shutil.which(name) for name in ('x86_64-w64-mingw32-ld', 'ld.bfd', 'ld')])
        for candidate in candidates:
            if candidate:
                result = self.tool([candidate, '-V'], success=False)
                supported = result.stdout + result.stderr
                if (result.returncode == 0 and 'GNU ld' in supported
                        and set(emulations).issubset(supported.split())):
                    return candidate
        self.skipTest('requires GNU ld with ' + ', '.join(emulations) +
                      ' emulations; set BALD_REFERENCE_PE_GNU_LD')

    def traditional(self, null=True, external=True, arch='x86_64', code=False, align=3, descriptors=1):
        directive = '.quad' if arch != 'i686' else '.long'
        ordinal = '0x8000000000000001' if arch != 'i686' else '0x80000001'
        return self.cc(f'trad-{null}-{external}-{arch}-{code}-{align}-{descriptors}',
                       '.section .idata$2,"' + ('xr' if code else 'dw') + '"\n.p2align 2\n' +
                       ('.globl head\nhead:\n' if external else '') +
                       '.rva ilt\n.long 0,0\n.rva dllname\n.rva iat\n' * descriptors +
                       ('.section .idata$3,"dw"\n.p2align 2\n.space 20\n' if null else '') +
                       f'.section .idata$4,"dw"\n.p2align {align}\nilt:' + directive + ' ' + ordinal + ',0\n'
                       f'.section .idata$5,"dw"\n.p2align {align}\niat:' + directive + ' ' + ordinal + ',0\n'
                       '.section .idata$7,"dr"\ndllname:.asciz "old.dll"\n', arch)

    def debug(self, symbol):
        return ('.section .debug$S,"dr"\n.long 4\n.long 0xf1,16\n.short 14,0x110d\n'
                '.long 0x74\n.secrel32 ' + symbol + '\n.secidx ' + symbol + '\n.asciz "v"\n')

    def pdb(self, name, objects, *flags, binary=BINARY):
        image = self.link(name, objects, '/debug:full', '/pdb:' + name + '.pdb', *flags, binary=binary)
        dump = self.tool(['llvm-pdbutil', 'dump', '-symbols', '-globals', '-publics', name + '.pdb']).stdout
        return image, dump

    def test_import_section_coordinates(self):
        for arch in ARCHES:
            width = 4 if arch == 'i686' else 8
            ptr = '.long' if width == 4 else '.quad'
            obj = self.entry(arch, '.data\n.secrel32 api\n.secidx api\n'
                             '.secrel32 __imp_api\n.secidx __imp_api\n' + ptr + ' api,__imp_api\n')
            image = self.link(arch, [obj, self.imp(arch=arch)])
            data = image.section(b'.data')
            for field, at in [(0, 12), (6, 12 + width)]:
                rva = int.from_bytes(data[at:at + width], 'little') - image.base
                number, offset = image.coordinate(rva)
                self.assertEqual((u16(data, field + 4), u32(data, field)), (number, offset))

    def test_import_names_can_start_with_imp_prefix(self):
        for binary in (BINARY, reference_lld('lld-link')):
            obj = self.entry(extra='.data\n.quad __imp_api\n')
            image = self.link('prefix', [obj, self.imp('__imp_api')], binary=binary)
            rva = int.from_bytes(image.section(b'.data')[:8], 'little') - image.base
            self.assertEqual(image.bytes(rva, 2), b'\xff\x25')
            _, dump = self.pdb('prefix-debug', [obj, self.imp('__imp_api')], binary=binary)
            self.assertIn('`__imp_api`', dump)
            self.assertIn('`__imp___imp_api`', dump)


    def test_load_config_spelling_depends_on_machine(self):
        for arch in ARCHES:
            good, wrong = ('__load_config_used', '_load_config_used') if arch == 'i686' else ('_load_config_used', '__load_config_used')
            obj = self.entry(arch, f'.section .rdata,"dr"\n.globl {wrong}\n{wrong}:.long 4\n')
            self.assertEqual(self.link('wrongcfg', [obj]).directory(10), (0, 0))
            obj = self.entry(arch, f'.section .rdata,"dr"\n.globl {wrong},{good}\n'
                             f'{wrong}:.long 4\n{good}:.long 8,0\n')
            image = self.link('rightcfg', [obj])
            self.assertEqual(image.directory(10), (image.sections[b'.rdata'][1] + 4, 8))

    def test_zero_storage_merged_into_code(self):
        for common in (False, True):
            tail = '.comm zero,8,3\n' if common else '.bss\n.globl zero\nzero:.space 8\n'
            obj = self.entry(extra='.data\n.quad zero\n' + tail)
            for binary in (BINARY, reference_lld('lld-link')):
                image = self.link('zero', [obj], '/merge:.bss=.text', binary=binary)
                rva = int.from_bytes(image.section(b'.data')[:8], 'little') - image.base
                self.assertEqual(image.bytes(rva, 8), bytes(8))
                self.assertEqual(image.bytes(image.entry, 1), b'\xc3')

    def test_merged_constructor_list_keeps_terminator(self):
        obj = self.entry(extra='.data\n.quad __CTOR_LIST__\n.section .ctors,"dw"\n.quad entry\n')
        image = self.link('ctor', [obj], '/lldmingw', '/merge:.ctors=.text')
        rva = int.from_bytes(image.section(b'.data')[:8], 'little') - image.base
        self.assertEqual(image.bytes(rva, 8), b'\xff' * 8)
        self.assertEqual(image.bytes(rva + 16, 8), bytes(8))

    def test_import_insertions_preserve_alignment(self):
        for arch in ARCHES:
            width = 4 if arch == 'i686' else 8
            pointer = '.long' if width == 4 else '.quad'
            for null, mixed in ((False, False), (True, False), (True, True), (False, True)):
                for align in (2, 3, 5):
                    obj = self.entry(arch, '.data\n' + pointer + ' api\n' if mixed else '')
                    inputs = [obj, self.traditional(null, arch=arch, align=align)]
                    if mixed:
                        inputs.append(self.imp(arch=arch))
                    for binary in (BINARY, reference_lld('lld-link')):
                        for debug in (False, True):
                            with self.subTest(arch=arch, null=null, mixed=mixed, align=align, debug=debug, binary=binary):
                                image = self.link('alignment', inputs, *(['/debug:full'] if debug else []), binary=binary)
                                imports = image.imports()
                                self.assertEqual(len(imports), 2 if mixed else 1)
                                self.assertEqual(sum(image.bytes(name, 8) == b'old.dll\0' for _, name, _ in imports), 1)
                                directory, size = image.directory(1)
                                self.assertEqual(size, 20 * (len(imports) + 1))
                                self.assertEqual(image.bytes(directory + 20 * len(imports), 20), bytes(20))
                                if debug:
                                    debug_rva, debug_size = image.directory(6)
                                    self.assertGreaterEqual(debug_size, 28)
                                    codeview = [image.bytes(debug_rva + at, 28) for at in range(0, debug_size, 28)
                                                if u32(image.bytes(debug_rva + at, 28), 12) == 2]
                                    self.assertEqual(len(codeview), 1)
                                    self.assertEqual(image.bytes(u32(codeview[0], 20), 4), b'RSDS')
                                for ilt, name, iat in imports:
                                    traditional = image.bytes(name, 8) == b'old.dll\0'
                                    required = 1 << align if traditional else width
                                    self.assertEqual((ilt % required, iat % required), (0, 0))
                                    if traditional:
                                        ordinal = ((1 << (8 * width - 1)) | 1).to_bytes(width, 'little') + bytes(width)
                                        self.assertEqual(image.bytes(ilt, 2 * width), ordinal)
                                        self.assertEqual(image.bytes(iat, 2 * width), ordinal)

    def test_traditional_pointer_alignment_follows_frontend(self):
        gnu = self.gnu_linker('i386pe', 'i386pep')
        for arch in ('x86_64', 'i686'):
            width = 4 if arch == 'i686' else 8
            entry = self.entry(arch)
            for null in (False, True):
                for align in (2, 3, 5):
                    native = self.traditional(null, arch=arch, align=align, descriptors=2)
                    for gnu_mode in (False, True):
                        reference = gnu if gnu_mode else reference_lld('lld-link')
                        for binary in (BINARY, reference):
                            with self.subTest(arch=arch, null=null, align=align, gnu=gnu_mode, binary=binary):
                                if gnu_mode:
                                    path = self.root / 'gnu-alignment.exe'
                                    self.tool([binary, '-m', 'i386pe' if width == 4 else 'i386pep',
                                               '-e', '_entry' if width == 4 else 'entry',
                                               '-o', path, entry, native])
                                    image = Image(path)
                                else:
                                    image = self.link('msvc-alignment', [entry, native], binary=binary)
                                imports = image.imports()
                                self.assertEqual(len(imports), 2)
                                directory, size = image.directory(1)
                                self.assertGreaterEqual(size, 60)
                                if not gnu_mode:
                                    self.assertEqual(size, 60)
                                self.assertEqual(image.bytes(directory + 40, 20), bytes(20))
                                required = max(1 << align, width) if gnu_mode else 1 << align
                                ordinal = ((1 << (8 * width - 1)) | 1).to_bytes(width, 'little') + bytes(width)
                                for ilt, name, iat in imports:
                                    self.assertEqual(image.bytes(name, 8), b'old.dll\0')
                                    self.assertEqual((ilt % required, iat % required), (0, 0))
                                    self.assertEqual(image.bytes(ilt, 2 * width), ordinal)
                                    self.assertEqual(image.bytes(iat, 2 * width), ordinal)

    def test_split_gnu_import_words_remain_adjacent(self):
        gnu = self.gnu_linker('i386pep')
        entry = self.entry()
        ordinal = (0x8000000000000001).to_bytes(8, 'little') + bytes(8)
        for null in (False, True):
            header = self.cc('split-header-' + str(null),
                '.section .idata$2,"dw"\n.p2align 2\n.rva split_ilt\n.long 0,0\n'
                '.rva split_name\n.rva split_iat\n' +
                ('.section .idata$3,"dw"\n.p2align 2\n.space 20\n' if null else '') +
                '.section .idata$7,"dr"\nsplit_name:.asciz "split.dll"\n')
            fragments = []
            for i, word in enumerate((1, 0x80000000, 0, 0)):
                fragments.append(self.cc('split-part-' + str(i),
                    '.section .idata$4,"dw"\n.p2align 2\n' +
                    ('.globl split_ilt\nsplit_ilt:\n' if i == 0 else '') + f'.long {word}\n' +
                    '.section .idata$5,"dw"\n.p2align 2\n' +
                    ('.globl split_iat\nsplit_iat:\n' if i == 0 else '') + f'.long {word}\n'))
            inputs = [entry, header, *fragments]
            for gnu_mode in (False, True):
                reference = gnu if gnu_mode else reference_lld('lld-link')
                for binary in (BINARY, reference):
                    with self.subTest(null=null, gnu=gnu_mode, binary=binary):
                        if gnu_mode:
                            path = self.root / 'split-gnu.exe'
                            self.tool([binary, '-m', 'i386pep', '-e', 'entry', '-o', path, *inputs])
                            image = Image(path)
                        else:
                            image = self.link('split-msvc', inputs, binary=binary)
                        imports = image.imports()
                        self.assertEqual(len(imports), 1)
                        ilt, name, iat = imports[0]
                        self.assertEqual(image.bytes(name, 10), b'split.dll\0')
                        self.assertEqual(image.bytes(ilt, 16), ordinal)
                        self.assertEqual(image.bytes(iat, 16), ordinal)

    def test_wholearchive_short_imports_are_eager(self):
        for binary in (BINARY, reference_lld('lld-link')):
            ent, lib = self.entry(), self.imp()
            image = self.link('whole', [ent, lib], '/wholearchive', '/opt:noref', binary=binary)
            self.assertEqual(len(image.imports()), 1)
            image = self.link('collected', [ent, lib], '/wholearchive', '/opt:ref', binary=binary)
            self.assertEqual(image.imports(), [])
            duplicate = self.link('duplicate', [ent, lib, self.imp(dll='other.dll')],
                                  '/wholearchive', binary=binary, success=False)
            self.assertNotEqual(duplicate.returncode, 0)
            self.assertIn('duplicate', duplicate.stderr.lower())
            # A DATA member defines only its IAT spelling; a bare reference
            # can still pull a real data definition from another archive.
            data = self.imp('item', 'data.dll', kind=1)
            real = self.cc('data-provider', '.data\n.globl item\nitem:.quad 42\n')
            archive = self.root / 'data-provider.lib'
            self.tool(['llvm-ar', 'rcs', archive, real])
            use = self.entry(extra='.data\n.quad item\n')
            image = self.link('whole-data', [use, archive], '/wholearchive:' + str(data), binary=binary)
            target = int.from_bytes(image.section(b'.data')[:8], 'little') - image.base
            self.assertEqual(image.bytes(target, 8), (42).to_bytes(8, 'little'))


    def test_discarded_local_cannot_bind_unrelated_global(self):
        winner = self.cc('winner', '.section .text$f,"xr",discard,f\n.globl f\nf:ret\n')
        loser = self.cc('loser', '.section .text$f,"xr",discard,f\n.globl f\nf:ret\n'
                        '.def collision;.scl 3;.type 0;.endef\ncollision:ret\n.data\n.quad collision\n')
        real = self.cc('real', '.data\n.globl collision\ncollision:.quad 42\n')
        for binary in (BINARY, reference_lld('lld-link')):
            out = self.root / 'discarded.exe'
            out.write_bytes(b'previous image')
            r = self.link('discarded', [self.entry(), winner, loser, real], binary=binary, success=False)
            self.assertNotEqual(r.returncode, 0)
            self.assertIn('discarded section', r.stderr)
            if binary == BINARY:
                self.assertEqual(out.read_bytes(), b'previous image')

    def test_explicit_start_entry_is_not_defaulted(self):
        for binary in (BINARY, reference_lld('lld-link')):
            obj = self.cc('start', '.text\n.globl _start\n_start:ret\n')
            image = self.link('start', [obj], '/entry:_start', binary=binary)
            self.assertEqual(image.entry, image.sections[b'.text'][1])

    def test_traditional_imports_allow_local_descriptor_labels(self):
        for binary in (BINARY, reference_lld('lld-link')):
            image = self.link('local-descriptor', [self.entry(), self.traditional(external=False)], binary=binary)
            self.assertEqual(len(image.imports()), 1)

    def test_delay_helper_can_be_imported(self):
        obj = self.entry(extra='call api\n')
        for binary in (BINARY, reference_lld('lld-link')):
            image = self.link('delay', [obj, self.imp(dll='delayed.dll'),
                                       self.imp('__delayLoadHelper2', 'helper.dll')],
                              '/delayload:delayed.dll', binary=binary)
            self.assertGreater(image.directory(13)[1], 0)
            self.assertEqual(len(image.imports()), 1)

    def test_pdb_absolute_section_relocation(self):
        for binary in (BINARY, reference_lld('lld-link')):
            obj = self.entry(extra=self.debug('absolute'))
            absolute = self.cc('absolute', '.globl absolute\nabsolute=42\n')
            image, dump = self.pdb('absolute', [obj, absolute], binary=binary)
            self.assertRegex(dump, rf'`v`\s+type = .*addr = {len(image.sections) + 1:04d}:0000')

    def test_pdb_import_relocations(self):
        absolute = self.cc('absolute', '.globl absolute\nabsolute=42\n')
        lib = self.imp()
        for symbol in ('api', '__imp_api', 'absolute'):
            self.env['BALD_CACHE'] = str(self.root / ('cache-' + symbol))
            for edit, padding in enumerate((0, 0, 512)):
                obj = self.entry(extra=f'mov ${edit},%eax\n.space {padding},0x90\n'
                                 '.data\n.quad ' + symbol + '\n' + self.debug(symbol))
                image, dump = self.pdb('debug-import-' + symbol, [obj, lib, absolute],
                                       '/incremental', '--no-fork', '--threads=1', '--stats')
                if edit:
                    self.assertIn('patch-link:', self.link_log)
                if symbol == 'absolute':
                    number, offset = len(image.sections) + 1, 0
                else:
                    rva = int.from_bytes(image.section(b'.data')[:8], 'little') - image.base
                    number, offset = image.coordinate(rva)
                self.assertRegex(dump, rf'`v`\s+type = .*addr = {number:04d}:{offset:04d}')
        # Discarded debug data must not crash a non-PDB incremental link.
        obj = self.entry(extra=self.debug('entry'))
        data = bytearray(obj.read_bytes())
        for i in range(u16(data, 2)):
            at = 20 + i * 40
            if data[at:at + 8] == b'.debug$S':
                reloc = u32(data, at + 24)
                struct.pack_into('<I', data, reloc + 4, 0xffffffff)
        obj.write_bytes(data)
        self.link('ignored-debug', [obj], '/incremental', '--no-fork')

    def test_pdb_import_publics_use_merged_section_coordinates(self):
        obj = self.entry(extra='.data\n.quad __imp_api\n')
        image, dump = self.pdb('merged-public', [obj, self.imp()], '/merge:.idata=.rdata')
        iat = image.imports()[0][2]
        number, offset = image.coordinate(iat)
        self.assertRegex(dump, rf'`__imp_api`\s+flags = none, addr = {number:04d}:{offset:04d}')

    def test_mixed_import_overlay_writes_all_terminators(self):
        obj = self.entry(extra='.data\n.quad api\n')
        image = self.link('mixed-code', [obj, self.traditional(), self.imp()], '/merge:.idata=.text')
        imports = image.imports()
        self.assertEqual(len(imports), 2)
        for ilt, name, iat in imports:
            self.assertEqual(image.bytes(ilt + 8, 8), bytes(8))
            self.assertEqual(image.bytes(iat + 8, 8), bytes(8))
            at = image.at(name)
            end = image.data.index(0, at)
            self.assertIn(image.data[at:end], (b'old.dll', b'sample.dll'))
        image = self.link('traditional-code', [self.entry(),
                                             self.traditional(null=False, code=True)])
        self.assertEqual(len(image.imports()), 1)


if __name__ == '__main__':
    unittest.main()
