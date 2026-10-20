#!/usr/bin/env python3
"""Independent Mach-O regressions found on main at 4be4e27af.

Usage: test-macho-link-audit.py BALD [unittest options]
Requires clang, llvm-ar, llvm-nm, llvm-objdump and libLTO. No Apple SDK/runtime.
The pinned reference LLD verifies supported behavior; imported aliases are a
Bald extension, checked against the provider's actual exported symbol name.
"""
import itertools
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BALD = str(Path(sys.argv.pop(1)).resolve())
LLD = reference_lld('ld64.lld')
ARCHES = ('arm64', 'x86_64')


class Audit(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='bald-macho-audit-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.serial = itertools.count()

    def tool(self, *args):
        return subprocess.run(list(map(str, args)), capture_output=True, text=True,
                              env=dict(os.environ, BALD_CACHE='0'), timeout=120)

    def require(self, *args):
        result = self.tool(*args)
        self.assertEqual(result.returncode, 0, result.stderr)
        return result.stdout

    def assemble(self, arch, source):
        path = self.root / f'{next(self.serial)}.s'
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.require('clang', '-target', f'{arch}-apple-macos11', '-c', path, '-o', obj)
        return obj

    def main(self, arch):
        return self.assemble(arch, '.text\n.globl _main\n_main:ret\n')

    def archive(self, *members):
        path = self.root / f'{next(self.serial)}.a'
        self.require('llvm-ar', 'rcs', path, *members)
        return path

    def link(self, arch, objects, flags=(), *, reference=False, success=True):
        image = self.root / f'{next(self.serial)}.dylib'
        linker = [LLD] if reference else [BALD, '--no-fork', '--threads=1']
        mode = [] if '-r' in flags else ['-dylib']
        result = self.tool(*linker, '-arch', arch, '-platform_version', 'macos', '11', '11',
                           *mode, '-o', image, *flags, *objects)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertNotEqual(result.returncode, 0, 'link unexpectedly succeeded')
        return image, result

    def symbols(self, image):
        return self.require('llvm-nm', '-nm', image)

    def dump(self, image, *options):
        return self.require('llvm-objdump', '--macho', *options, image)

    def test_flat_namespace_preserves_undefined_errors(self):
        for arch in ARCHES:
            call = 'bl' if arch == 'arm64' else 'callq'
            obj = self.assemble(arch, f'.text\n.globl _main\n_main:{call} _missing\nret\n')
            for reference in (False, True):
                _, result = self.link(arch, [obj], ['-flat_namespace'],
                                      reference=reference, success=False)
                self.assertIn('_missing', result.stderr)
                self.link(arch, [obj], ['-flat_namespace', '-undefined', 'dynamic_lookup'],
                          reference=reference)

    def test_last_namespace_option_wins(self):
        for arch in ARCHES:
            obj = self.main(arch)
            for reference in (False, True):
                for first, last, twolevel in [('flat', 'twolevel', True),
                                               ('twolevel', 'flat', False)]:
                    image, _ = self.link(arch, [obj], [f'-{first}_namespace',
                                         f'-{last}_namespace'], reference=reference)
                    flags = struct.unpack_from('<I', image.read_bytes(), 24)[0]
                    self.assertEqual(bool(flags & 0x80), twolevel)

    def test_suppress_and_warning_require_flat_namespace(self):
        for arch in ARCHES:
            obj = self.main(arch)
            for reference in (False, True):
                for policy in ('suppress', 'warning'):
                    flags = ['-undefined', policy]
                    _, result = self.link(arch, [obj], flags, reference=reference, success=False)
                    self.assertIn('only valid', result.stderr)
                    self.link(arch, [obj], flags + ['-flat_namespace', '-twolevel_namespace'],
                              reference=reference, success=False)
                    for valid in [flags + ['-flat_namespace'], ['-flat_namespace'] + flags,
                                  flags + ['-undefined', 'error']]:
                        self.link(arch, [obj], valid, reference=reference)

    def test_no_dead_strip_keeps_common_definitions(self):
        for arch in ARCHES:
            common = self.assemble(arch, '.comm _kept,32,4\n.no_dead_strip _kept\n'
                                  '.comm _discarded,32,4\n')
            for reference in (False, True):
                image, _ = self.link(arch, [self.main(arch), common],
                                     ['-dead_strip', '-unexported_symbol', '*'], reference=reference)
                symbols = self.symbols(image)
                self.assertIn('_kept', symbols)
                # LLD keeps every dylib common even under export filters;
                # Bald can still strip the unpinned one, as its policy allows.
                if not reference:
                    self.assertNotIn('_discarded', symbols)
                    partial, _ = self.link(arch, [common], ['-r'])
                    final, _ = self.link(arch, [self.main(arch), partial],
                                         ['-dead_strip', '-unexported_symbol', '*'])
                    self.assertIn('_kept', self.symbols(final))
                    self.assertNotIn('_discarded', self.symbols(final))

    def test_initializer_types_are_roots_with_custom_names(self):
        for arch in ARCHES:
            for kind in ('init', 'term'):
                obj = self.assemble(arch, f'.section __DATA,__custom_{kind},mod_{kind}_funcs\n'
                                    '.quad _callback\n.text\n_callback:ret\n'
                                    '.subsections_via_symbols\n')
                for reference in (False, True):
                    image, _ = self.link(arch, [self.main(arch), obj], ['-dead_strip'],
                                         reference=reference)
                    self.assertIn(f'__custom_{kind}', self.dump(image, '--section-headers'))
                    self.assertIn('_callback', self.symbols(image))

    def test_library_object_names_are_searched_verbatim(self):
        for arch in ARCHES:
            obj = self.assemble(arch, '.text\n.globl _crt\n_crt:ret\n')
            for reference in (False, True):
                for search in ('-search_paths_first', '-search_dylibs_first'):
                    image, _ = self.link(arch, [self.main(arch)],
                                         [f'-L{self.root}', '-l' + obj.name, search],
                                         reference=reference)
                    self.assertIn('_crt', self.symbols(image))

    def test_objc_does_not_force_load_metadata_only_members(self):
        for arch in ARCHES:
            main = self.main(arch)
            for section in ('__cfstring', '__objc_methname', '__objc_imageinfo'):
                # The missing reference makes an unwanted extraction observable.
                obj = self.assemble(arch, f'.section __DATA,{section}\n.quad _missing\n')
                archive = self.archive(obj)
                for reference in (False, True):
                    self.link(arch, [main, archive], ['-ObjC'], reference=reference)
            for section in ('__objc_classlist', '__objc_catlist'):
                obj = self.assemble(arch, '.data\n.globl _OBJC_CLASS_$_Fixture\n'
                                    '_OBJC_CLASS_$_Fixture:.quad 0\n'
                                    f'.section __DATA,{section},regular,no_dead_strip\n'
                                    '.quad _OBJC_CLASS_$_Fixture\n')
                archive = self.archive(obj)
                for reference in (False, True):
                    image, _ = self.link(arch, [main, archive], ['-ObjC'], reference=reference)
                    self.assertIn('_OBJC_CLASS_$_Fixture', self.symbols(image))

    def test_mixed_archives_preserve_native_force_loading(self):
        # The libLTO path is selected explicitly so the same test works on Linux.
        libdir = Path(self.require('llvm-config', '--libdir').strip())
        library = next((libdir / name for name in ('libLTO.so', 'libLTO.dylib')
                        if (libdir / name).is_file()), None)
        self.assertIsNotNone(library, 'libLTO is required for this regression')
        for arch in ARCHES:
            source = self.root / f'{arch}.c'
            source.write_text('int bitcode_member(void) { return 7; }\n')
            bitcode = source.with_suffix('.bc')
            self.require('clang', '-target', f'{arch}-apple-macos11', '-emit-llvm',
                         '-c', source, '-o', bitcode)
            native = self.assemble(arch, '.text\n.globl _native,_OBJC_CLASS_$_Fixture\n'
                                   '_native:\n_OBJC_CLASS_$_Fixture:ret\n'
                                   '.section __DATA,__objc_classlist,regular,no_dead_strip\n.quad _native\n')
            archive = self.archive(native, bitcode)
            for mode in (['-ObjC'], ['-all_load'], ['-force_load', archive]):
                objects = [self.main(arch)] + ([] if mode[0] == '-force_load' else [archive])
                for reference in (False, True):
                    image, _ = self.link(arch, objects, [*mode, '-lto_library', library],
                                         reference=reference)
                    self.assertIn('_native', self.symbols(image))

    def test_import_alias_pointers_bind_the_provider_name(self):
        for arch in ARCHES:
            obj = self.assemble(arch, '.data\n.globl _pointer\n_pointer:.quad _alias+16\n')
            provider = self.assemble(arch, '.data\n.globl _target\n_target:.quad 123\n')
            library, _ = self.link(arch, [provider], ['-install_name', '/provider.dylib'])
            for chains in (False, True):
                image, _ = self.link(arch, [obj, library], ['-alias', '_target', '_middle',
                                     '-alias', '_middle', '_alias',
                                     '-fixup_chains' if chains else '-no_fixup_chains'])
                if chains:
                    imports = chained_imports(image)
                    self.assertIn(('_target', 1), imports)
                    self.assertNotIn(('_alias', 1), imports)
                else:
                    bindings = self.dump(image, '--bind')
                    self.assertRegex(bindings, r'16\s+provider\s+_target\b')
                    self.assertNotRegex(bindings, r'provider\s+_alias\b')

    def test_weak_tlvp_slots_follow_coalescing(self):
        for arch in ARCHES:
            access = ('adrp x0,_v@TLVPPAGE\nldr x0,[x0,_v@TLVPPAGEOFF]' if arch == 'arm64'
                      else 'movq _v@TLVP(%rip),%rax')
            obj = self.assemble(arch, '.text\n.globl _main\n_main:' + access + '\nret\n'
                                '.section __DATA,__thread_vars,thread_local_variables\n'
                                '.globl _v\n.weak_definition _v\n_v:.quad __tlv_bootstrap\n'
                                '.quad 0\n.quad _initial\n'
                                '.section __DATA,__thread_data,thread_local_regular\n_initial:.quad 42\n')
            for reference in (False, True):
                for chains in (False, True):
                    image, _ = self.link(arch, [obj], ['-undefined', 'dynamic_lookup',
                                         '-fixup_chains' if chains else '-no_fixup_chains'],
                                         reference=reference)
                    if chains:
                        self.assertIn(('_v', -3), chained_imports(image))
                    else:
                        self.assertRegex(self.dump(image, '--weak-bind'), r'__thread_ptrs\s+.*\s_v\b')
                        self.assertRegex(self.dump(image, '--rebase'), r'__thread_ptrs\s+')


def chained_imports(path):
    """Decode names and signed library ordinals from LC_DYLD_CHAINED_FIXUPS."""
    data = path.read_bytes()
    position = 32
    for _ in range(struct.unpack_from('<I', data, 16)[0]):
        cmd, size = struct.unpack_from('<II', data, position)
        if cmd == 0x80000034:
            start = struct.unpack_from('<I', data, position + 8)[0]
            _, _, imports, symbols, count, fmt, _ = struct.unpack_from('<7I', data, start)
            result = []
            for index in range(count):
                record = start + imports + index * {1: 4, 2: 8, 3: 16}[fmt]
                if fmt == 3:
                    value = struct.unpack_from('<Q', data, record)[0]
                    ordinal = struct.unpack_from('<h', data, record)[0]
                    name_offset = value >> 32
                else:
                    value = struct.unpack_from('<I', data, record)[0]
                    ordinal = struct.unpack_from('<b', data, record)[0]
                    name_offset = value >> 9
                name_at = start + symbols + name_offset
                name = data[name_at:data.index(0, name_at)].decode()
                result.append((name, ordinal))
            return result
        position += size
    raise AssertionError('no chained fixups command')


if __name__ == '__main__':
    unittest.main()
