#!/usr/bin/env python3
"""F77/F89-F95 cross-link checks with independent metadata decoding."""
import hashlib
import json
import os
import struct
import unittest
from script_support import load_script

f = load_script('test-macho-link-followup.py', 'f89_f95_fixtures')


class Contracts(unittest.TestCase):
    setUp = f.Followup.setUp
    cc = f.Followup.cc
    main = f.Followup.main
    stub = f.Followup.stub

    # Independent personality/GOT identity control from the established suite.
    test_local_personalities_keep_their_object_identity = f.Followup.test_local_personalities_keep_their_object_identity

    def tool(self, *args, cache=False):
        result = f.Followup.tool(self, *args, cache=cache)
        log = os.environ.get('BALD_CORRECTNESS_ROUTE_LOG')
        if log and '--incremental' in args:
            with open(log, 'a') as stream:
                stream.write(json.dumps({'command': list(map(str, args)),
                                         'returncode': result.returncode,
                                         'stderr': result.stderr}) + '\n')
        return result

    def link(self, arch, objects, flags=(), **kwargs):
        path = self.directory / ('cached.dylib' if kwargs.get('cache') else f'image-{self.serial + 1}.dylib')
        before = None
        if not kwargs.get('success', True):
            if not path.exists():
                path.write_bytes(b'previous output')
            before = path.read_bytes()
        if kwargs.get('cache') and not kwargs.get('reference'):
            flags = [*flags, '--verbose', '--stats']
        result = f.Followup.link(self, arch, objects, flags, **kwargs)
        if before is not None:
            self.assertEqual(path.read_bytes(), before)
        return result

    def verify_commands(self, path):
        data = path.read_bytes()
        count, size = struct.unpack_from('<II', data, 16)
        at = 32
        for _ in range(count):
            cmd, length = struct.unpack_from('<II', data, at)
            self.assertGreaterEqual(length, 8)
            self.assertEqual(length % 8, 0)
            self.assertLessEqual(at + length, 32 + size)
            if cmd in (0x1d, 0x26, 0x29, 0x80000033, 0x80000034):
                off, extent = struct.unpack_from('<II', data, at + 8)
                self.assertLessEqual(off + extent, len(data))
                if cmd == 0x1d:
                    blob = data[off:off + extent]
                    magic, total, slots = struct.unpack_from('>III', blob)
                    self.assertEqual(magic, 0xfade0cc0)
                    self.assertLessEqual(total, extent)
                    for slot in range(slots):
                        kind, cd_at = struct.unpack_from('>II', blob, 12 + 8 * slot)
                        if kind != 0:
                            continue
                        cd = blob[cd_at:]
                        self.assertEqual(struct.unpack_from('>I', cd)[0], 0xfade0c02)
                        hash_at, _, special, pages, limit = struct.unpack_from('>IIIII', cd, 16)
                        width, algo, _, power = struct.unpack_from('BBBB', cd, 36)
                        self.assertEqual(algo, 2)
                        self.assertEqual(width, 32)
                        self.assertEqual(limit, off)
                        self.assertEqual(pages, (limit + (1 << power) - 1) >> power)
                        for page in range(pages):
                            start = page << power
                            digest = hashlib.sha256(data[start:min(start + (1 << power), limit)]).digest()
                            self.assertEqual(cd[hash_at + page * width:hash_at + (page + 1) * width], digest)
            at += length
        self.assertEqual(at, 32 + size)

    def test_lazy_corrupt_provider_is_validated_only_when_demanded(self):
        for arch in f.ARCHES:
            member = self.cc(arch, '.data\n.globl _bad\n_bad:.quad _main\n')
            valid = member.read_bytes()
            data = bytearray(member.read_bytes())
            at = 32
            for _ in range(struct.unpack_from('<I', data, 16)[0]):
                cmd, length = struct.unpack_from('<II', data, at)
                if cmd == 0x19:
                    for i in range(struct.unpack_from('<I', data, at + 64)[0]):
                        section = at + 72 + 80 * i
                        reloc, count = struct.unpack_from('<II', data, section + 56)
                        if count:
                            struct.pack_into('<i', data, reloc, 0x7fffffff)
                at += length
            main = self.main(arch)
            for thin in [False, True]:
                archive = self.directory / ('libbad-' + arch + ('-thin' if thin else '') + '.a')
                for contents in [valid, bytes(data), valid]:
                    member.write_bytes(contents)
                    archive.unlink(missing_ok=True)
                    result = self.tool('llvm-ar', 'rcsT' if thin else 'rcs', archive, member)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    for reference in [False, True]:
                        for selection in [(), ('-ObjC',)]:
                            self.link(arch, [main, archive], selection, reference=reference, cache=not reference)
                        for flags in [('-u', '_bad'), ('-ObjC', '-u', '_bad'), ('-all_load',), ('-force_load', str(archive))]:
                            with self.subTest(arch=arch, thin=thin, corrupt=contents != valid,
                                              flags=flags, reference=reference):
                                self.link(arch, [main, archive], flags, reference=reference,
                                          cache=not reference, success=contents == valid)

    def test_objc_selected_corrupt_classlist_is_not_hidden_by_lazy_fallback(self):
        for arch in f.ARCHES:
            member = self.cc(arch, '.section __DATA,__objc_classlist\n.globl _OBJC_CLASS_$_Thing\n_OBJC_CLASS_$_Thing:.quad _main\n')
            data = bytearray(member.read_bytes())
            at = 32
            for _ in range(struct.unpack_from('<I', data, 16)[0]):
                cmd, length = struct.unpack_from('<II', data, at)
                if cmd == 0x19:
                    for i in range(struct.unpack_from('<I', data, at + 64)[0]):
                        reloc, count = struct.unpack_from('<II', data, at + 72 + i * 80 + 56)
                        if count:
                            struct.pack_into('<i', data, reloc, 0x7fffffff)
                at += length
            member.write_bytes(data)
            archive = self.directory / ('libobjc-' + arch + '.a')
            result = self.tool('llvm-ar', 'rcs', archive, member)
            self.assertEqual(result.returncode, 0, result.stderr)
            main = self.main(arch)
            for reference in [False, True]:
                self.link(arch, [main, archive], reference=reference)
                self.link(arch, [main, archive], ['-ObjC'], reference=reference, success=False)

    def test_mixed_bitcode_archive_keeps_unselected_native_corruption_lazy(self):
        for arch in f.ARCHES:
            member = self.cc(arch, '.data\n.globl _bad\n_bad:.quad _main\n')
            valid = bytearray(member.read_bytes())
            corrupt = bytearray(valid)
            at = 32
            for _ in range(struct.unpack_from('<I', corrupt, 16)[0]):
                cmd, length = struct.unpack_from('<II', corrupt, at)
                if cmd == 0x19:
                    for i in range(struct.unpack_from('<I', corrupt, at + 64)[0]):
                        reloc, count = struct.unpack_from('<II', corrupt, at + 72 + i * 80 + 56)
                        if count:
                            struct.pack_into('<i', corrupt, reloc, 0x7fffffff)
                at += length
            source = self.directory / 'unused.c'
            source.write_text('int unused(void){return 7;}')
            bitcode = self.directory / 'unused.bc'
            result = self.tool('clang', '-target', arch + '-apple-macos11', '-flto', '-c', source, '-o', bitcode)
            self.assertEqual(result.returncode, 0, result.stderr)
            main = self.main(arch)
            archive = self.directory / ('libmixed-' + arch + '.a')
            for contents in [valid, corrupt, valid]:
                member.write_bytes(contents)
                archive.unlink(missing_ok=True)
                result = self.tool('llvm-ar', 'rcs', archive, member, bitcode)
                self.assertEqual(result.returncode, 0, result.stderr)
                for reference in [False, True]:
                    self.link(arch, [main, archive], reference=reference)
                    self.link(arch, [main, archive], ['-u', '_bad'], reference=reference,
                              success=contents == valid)

    def test_load_command_and_signature_option_matrix(self):
        for arch in f.ARCHES:
            obj = self.main(arch)
            system = self.stub(arch, 'libSystem', 'exports:\n  - targets: [ ' + arch + '-macos ]\n    symbols: [ dyld_stub_binder ]\n')
            for kind in [[], ['-bundle'], ['-execute', '-e', '_main']]:
                for signed in [True, False]:
                    for chains in [True, False]:
                        flags = [*kind, '-adhoc_codesign' if signed else '-no_adhoc_codesign',
                                 '-fixup_chains' if chains else '-no_fixup_chains',
                                 '-rpath', '/a/path', '-headerpad', '100']
                        if '-execute' in kind:
                            flags += ['-pagezero_size', '0']
                        with self.subTest(arch=arch, flags=flags):
                            for reference in [False, True]:
                                image = self.link(arch, [obj, system], flags, reference=reference)
                                self.verify_commands(image)

    def fat(self, slices, wide=False):
        stride = 32 if wide else 20
        offset = 8 + stride * len(slices)
        table = bytearray(struct.pack('>II', 0xcafebabf if wide else 0xcafebabe, len(slices)))
        payload = bytearray()
        for path in slices:
            data = path.read_bytes()
            cpu, subtype = struct.unpack_from('<II', data, 4)
            table += struct.pack('>IIQQII' if wide else '>IIIII', cpu, subtype, offset, len(data), 0, *([0] if wide else []))
            payload += data
            offset += len(data)
        path = self.directory / 'universal'
        path.write_bytes(table + payload)
        return path

    def test_specialized_bundle_loader_and_recursive_dylib_slices(self):
        for baseline, specialized, subtype in [('arm64', 'arm64e', 2), ('x86_64', 'x86_64h', 8)]:
            providers, umbrellas, loaders = [], [], []
            for arch, label in [(baseline, 'baseline'), (specialized, 'special')]:
                obj = self.cc(arch, '.text\n.globl _' + label + '\n_' + label + ':ret\n')
                self.assertEqual(struct.unpack_from('<I', obj.read_bytes(), 8)[0] & 0xffffff,
                                 subtype if arch == specialized else (0 if baseline == 'arm64' else 3))
                folder = self.directory / label
                folder.mkdir(exist_ok=True)
                child = folder / 'child.dylib'
                output = self.link(arch, [obj], ['-install_name', '@rpath/child.dylib'])
                child.write_bytes(output.read_bytes())
                providers.append(child)
                umbrella_obj = self.cc(arch, '.text\n.globl _umbrella\n_umbrella:ret\n')
                umbrellas.append(self.link(arch, [umbrella_obj], ['-reexport_library', child,
                    '-rpath', '@loader_path/' + label]))
                system = self.stub(baseline, 'libSystem', 'exports:\n  - targets: [ ' + baseline + '-macos ]\n    symbols: [ dyld_stub_binder ]\n')
                loaders.append(self.link(arch, [obj, system], ['-execute', '-e', '_' + label]))
            consumer = self.cc(specialized, '.data\n.globl _pointer\n_pointer:.quad _special\n')
            for wide in [False, True]:
                for reverse in [False, True]:
                    for slices, flags in [(loaders, ['-bundle']), (umbrellas, [])]:
                        universal = self.fat(list(reversed(slices)) if reverse else slices, wide)
                        for reference in [False, True]:
                            with self.subTest(arch=specialized, wide=wide, reverse=reverse,
                                              loader=bool(flags), reference=reference):
                                args = [*flags, '-bundle_loader', universal] if flags else []
                                inputs = [consumer] if flags else [consumer, universal]
                                # LLD 23 does not accept FAT64 here and selects
                                # baseline exports for both specialized target names.
                                # Keep accepted thin-reference controls below.
                                self.link(specialized, inputs, args, reference=reference,
                                          success=not reference, cache=not reference)
            self.link(specialized, [consumer], ['-bundle', '-bundle_loader', loaders[1]], reference=True)
            self.link(specialized, [consumer, umbrellas[1]], reference=True)
            universal = self.fat(providers)
            original = consumer.read_bytes()
            initial = self.cc(specialized, '.data\n.globl _pointer\n_pointer:.quad 0\n')
            consumer.write_bytes(initial.read_bytes())
            self.link(specialized, [consumer, universal], cache=True)
            consumer.write_bytes(original)
            self.link(specialized, [consumer, universal], cache=True)

    def test_equal_code_with_different_dwarf_cfi_does_not_fold(self):
        for arch in f.ARCHES:
            source = '.text\n.subsections_via_symbols\n'
            for label, offset in [('a', 16), ('b', 32)]:
                source += f'.globl _{label}\n.private_extern _{label}\n_{label}:\n.cfi_startproc\n.cfi_def_cfa_offset {offset}\n'
                # A CFA expression forces a DWARF fallback instead of two
                # compact records that happen to have the same mode bits.
                source += '.cfi_escape 0x0f,0x02,0x77,' + str(offset) + '\nret\n.cfi_endproc\n'
            obj = self.cc(arch, source)
            for reference in [False, True]:
                image = f.Image(self.link(arch, [obj], ['--icf=all'], reference=reference))
                self.assertNotEqual(image.symbols['_a'], image.symbols['_b'])
                self.assertIn(('__TEXT', '__eh_frame'), image.sections)

    def test_unwind_lookup_covers_explicit_records_and_uncovered_gaps(self):
        for arch in f.ARCHES:
            width = 4 if arch == 'arm64' else 1
            source = '.text\n.subsections_via_symbols\n'
            for label in ['a', 'gap', 'b']:
                source += '.globl _' + label + '\n_' + label + ':ret\n'
            source += '.section __LD,__compact_unwind,regular,debug\n.p2align 3\n'
            encoding = 0x02000000
            for label in ['a', 'b']:
                source += f'.quad _{label}\n.long {width}\n.long {encoding}\n.quad 0,0\n'
            obj = self.cc(arch, source)
            for reference in [False, True]:
                image = f.Image(self.link(arch, [obj], reference=reference))
                _, size, offset = image.sections['__TEXT', '__unwind_info']
                data = image.data[offset:offset + size]
                common_at, common_count, _, _, index_at, index_count = struct.unpack_from('<IIIIII', data, 4)
                records = []
                for page in range(index_count - 1):
                    base, at, _ = struct.unpack_from('<III', data, index_at + 12 * page)
                    kind, entry_at, count = struct.unpack_from('<IHH', data, at)
                    for i in range(count):
                        if kind == 2:
                            start, enc = struct.unpack_from('<II', data, at + entry_at + i * 8)
                        else:
                            self.assertEqual(kind, 3)
                            local_at = struct.unpack_from('<H', data, at + 8)[0]
                            packed = struct.unpack_from('<I', data, at + entry_at + i * 4)[0]
                            start, enc_index = base + (packed & 0xffffff), packed >> 24
                            enc = struct.unpack_from('<I', data, common_at + 4 * enc_index if enc_index < common_count
                                                     else at + local_at + 4 * (enc_index - common_count))[0]
                        records.append((start, enc))
                end = struct.unpack_from('<I', data, index_at + 12 * (index_count - 1))[0]
                # Dylib VM offsets start at zero for these fixtures.
                for label, expected in [('a', encoding), ('gap', 0), ('b', encoding)]:
                    start = image.symbols['_' + label]
                    for address in [start, start + width - 1]:
                        selected = [enc for low, enc in records if low <= address]
                        self.assertTrue(selected)
                        self.assertLess(address, end)
                        self.assertEqual(selected[-1], expected)

    def test_local_addends_at_neighbor_boundaries(self):
        for arch in f.ARCHES:
            for offset in [7, 8, 9]:
                obj = self.cc(arch, '.data\n.subsections_via_symbols\n'
                              '_array:.quad 1\n_neighbor:.quad 2\n'
                              '.globl _pointer\n_pointer:.quad _array+' + str(offset) + '\n')
                values = []
                for reference in [False, True]:
                    path = self.link(arch, [obj], ['-dead_strip', '-exported_symbol', '_pointer'], reference=reference)
                    image = f.Image(path)
                    values.append(image.read(image.symbols['_pointer']) - image.symbols['_array'])
                self.assertEqual(values, [offset, offset])

    def test_logical_boundaries_follow_growth_shrink_and_restore(self):
        for arch in f.ARCHES:
            refs = self.cc(arch, '.data\n.globl _bounds\n_bounds:\n'
                           '.quad section$start$__DATA$__registry\n'
                           '.quad section$end$__DATA$__registry\n')
            for size in [8, 32, 1, 0, 16]:
                obj = self.cc(arch, '.section __DATA,__registry\n' + '.byte 7\n' * size)
                for cache in [False, True]:
                    with self.subTest(arch=arch, size=size, cache=cache):
                        path = self.link(arch, [refs, obj], cache=cache)
                        image = f.Image(path)
                        start = image.read(image.symbols['_bounds'])
                        end = image.read(image.symbols['_bounds'] + 8)
                        self.assertEqual(end - start, size)
                        self.verify_commands(path)


if __name__ == '__main__':
    unittest.main()
