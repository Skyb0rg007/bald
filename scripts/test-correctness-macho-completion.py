#!/usr/bin/env python3
"""F40/F68/F70/F72: reference graph/input contracts and retained transitions."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()


class MachoContracts(Audit):
    def flags(self, arch, extra=()):
        return ['-arch', arch, '-dylib', '-platform_version', 'macos', '11', '11',
                '-install_name', '/audit', '-no_uuid', *extra]

    def stub(self, path, arch, install, symbols=(), reexports=(), tls=False):
        path.parent.mkdir(parents=True, exist_ok=True)
        text = f'--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: {install}\n'
        if symbols:
            text += f'exports:\n  - targets: [ {arch}-macos ]\n    ' + ('thread-local-symbols' if tls else 'symbols') + ': [ ' + ', '.join(symbols) + ' ]\n'
        if reexports:
            text += f'reexported-libraries:\n  - targets: [ {arch}-macos ]\n    libraries: [ ' + ', '.join(repr(edge) for edge in reexports) + ' ]\n'
        path.write_text(text + '...\n')
        return path

    def imports(self, path):
        image = macho(path)
        libraries = []
        for cmd, data in image['commands']:
            if cmd in [0xc, 0x80000018, 0x8000001f, 0x80000023]:
                at = struct.unpack_from('<I', data, 8)[0]
                libraries.append(data[at:].split(b'\0', 1)[0].decode())
        imports = {}
        for name, row in image['symbols'].items():
            if row[0] & 14 == 0:
                ordinal = row[2] >> 8
                self.assertTrue(1 <= ordinal <= len(libraries), (name, ordinal, libraries))
                imports[name] = (row[0], row[2] & 255, libraries[ordinal - 1])
        return sorted(libraries), imports

    def test_f40_parent_relative_diamonds_override_and_missing_edges(self):
        for arch in ['arm64', 'x86_64']:
            for public in [False, True]:
                for implicit in [False, True]:
                    with self.subTest(arch=arch, public=public, implicit=implicit):
                        main = self.obj('main', '.data\n.globl _root\n_root:.quad _foo,_bar\n', arch + '-apple-macos11')
                        child_install = '/usr/lib/libcommon.dylib' if public else '/private/common'
                        left = self.stub(self.root / 'left/parent.tbd', arch, '/left', ['_anchor_left'], ['@loader_path/child.tbd'])
                        right = self.stub(self.root / 'right/parent.tbd', arch, '/right', ['_anchor_right'], ['@loader_path/child.tbd'])
                        self.stub(self.root / 'left/child.tbd', arch, child_install, ['_foo'])
                        self.stub(self.root / 'right/child.tbd', arch, child_install, ['_bar'])
                        flags = self.flags(arch, [] if implicit else ['-no_implicit_dylibs'])
                        for order in [(left, right), (right, left)]:
                            reference, ref = self.link('ld64.lld', [main, *order], flags, output='reference', reference=True)
                            accepted = reference.returncode == 0
                            if not accepted: print("F40 reference:", reference.stderr.decode(), flush=True)
                            image, _ = self.compare('ld64.lld', [main, *order], flags, success=accepted)
                            if accepted:
                                self.assertEqual(self.imports(image), self.imports(ref))
                                _, log = self.compare('ld64.lld', [main, *order], flags)
                                self.assertIn('null-link:', log)
                        # An explicit install-name override must resolve both imports.
                        replacement = self.stub(self.root / 'replacement.tbd', arch, '/replacement', ['_foo', '_bar'])
                        override = ['-dylib_file', '@loader_path/child.tbd:' + str(replacement)]
                        reference, ref = self.link('ld64.lld', [main, left, right], [*flags, *override], output='reference', reference=True)
                        image, _ = self.compare('ld64.lld', [main, left, right], [*flags, *override], success=reference.returncode == 0)
                        if reference.returncode == 0:
                            # LLD ignores this relative TBD edge override. Bald
                            # applies the explicitly requested edge substitution.
                            bindings = self.imports(image)[1]
                            self.assertEqual(bindings['_foo'][2], '/left')
                            self.assertEqual(bindings['_bar'][2], '/left')

    def test_f40_one_root_diamond_and_cycles_keep_parent_context(self):
        for arch in ['arm64', 'x86_64']:
            main = self.obj('main', '.data\n.globl _root\n_root:.quad _foo,_bar\n', arch + '-apple-macos11')
            left = self.stub(self.root / 'left/parent.tbd', arch, '/left', reexports=['@loader_path/child.tbd'])
            right = self.stub(self.root / 'right/parent.tbd', arch, '/right', reexports=['@loader_path/child.tbd'])
            root = self.stub(self.root / 'root.tbd', arch, '/root', reexports=[str(left), str(right)])
            for cyclic in [False, True, False]:
                self.stub(self.root / 'left/child.tbd', arch, '/private/left', ['_foo'], [str(root)] if cyclic else [])
                self.stub(self.root / 'right/child.tbd', arch, '/private/right', ['_bar'])
                result, ref = self.link('ld64.lld', [main, root], self.flags(arch), reference=True, output='reference')
                self.assertEqual(result.returncode, 0, result.stderr)
                image, _ = self.compare('ld64.lld', [main, root], self.flags(arch))
                # LLD's fallback retry changes the umbrella to the intermediate
                # parent; Bald preserves the outer umbrella while resolving both
                # parent-relative children (both ownership policies are explicit).
                bindings = self.imports(image)[1]
                self.assertEqual(bindings['_foo'][2], '/root')
                self.assertEqual(bindings['_bar'][2], '/root')

    def test_f40_distinct_paths_with_one_install_name_keep_all_exports(self):
        for arch in ['arm64', 'x86_64']:
            main = self.obj('main', '.data\n.globl _refs\n_refs:.quad _foo,_bar\n', arch + '-apple-macos11')
            left = self.stub(self.root / 'one.tbd', arch, '/same', ['_foo'])
            right = self.stub(self.root / 'two.tbd', arch, '/same', ['_bar'])
            for order in [(left, right), (right, left)]:
                reference, ref = self.link('ld64.lld', [main, *order], self.flags(arch), reference=True, output='reference')
                self.assertEqual(reference.returncode, 0, reference.stderr)
                image, _ = self.compare('ld64.lld', [main, *order], self.flags(arch))
                self.assertEqual(self.imports(image), self.imports(ref))

    def test_f68_tlv_definition_changes_and_imports(self):
        for arch in ['arm64', 'x86_64']:
            code = ('adrp x0,_tls@TLVPPAGE\nldr x0,[x0,_tls@TLVPPAGEOFF]\nret' if arch == 'arm64'
                    else 'movq _tls@TLVP(%rip),%rax\nret')
            main = self.obj('main', '.text\n.globl _get\n_get:' + code + '\n.subsections_via_symbols\n', arch + '-apple-macos11')
            for valid in [True, False, True]:
                provider = self.obj('provider', ('.zerofill __DATA,__thread_bss,_init,8,3\n'
                    '.section __DATA,__thread_vars,thread_local_variables\n.globl _tls\n_tls:.quad _bootstrap,0,_init\n'
                    '.text\n_bootstrap:ret\n' if valid else '.data\n.globl _tls\n_tls:.quad 0,0,0\n'), arch + '-apple-macos11')
                for reference in [True, False]:
                    result, _ = self.link('ld64.lld', [main, provider], self.flags(arch), reference=reference, output='reference')
                    self.assertEqual(result.returncode == 0, valid, result.stderr)
                image, _ = self.compare('ld64.lld', [main, provider], self.flags(arch), success=valid)
                if valid:
                    self.assertEqual(macho(image)['sections']['__DATA', '__thread_vars'][2] & 255, 0x13)
            for tls in [True, False, True]:
                library = self.stub(self.root / 'tls.tbd', arch, '/tls', ['_tls'], tls=tls)
                result, ref = self.link('ld64.lld', [main, library], self.flags(arch), reference=True, output='reference')
                image, _ = self.compare('ld64.lld', [main, library], self.flags(arch), success=result.returncode == 0)
                if result.returncode == 0:
                    self.assertEqual(self.imports(image), self.imports(ref))

    def test_f68_final_local_alias_weak_common_and_absolute_kinds(self):
        for arch in ['arm64', 'x86_64']:
            code = ('adrp x0,_tls@TLVPPAGE\nldr x0,[x0,_tls@TLVPPAGEOFF]\nret' if arch == 'arm64'
                    else 'movq _tls@TLVP(%rip),%rax\nret')
            definitions = [
                '.data\n_tls:.quad 0,0,0\n',
                '.section __DATA,__thread_data,thread_local_regular\n_tls:.quad 0,0,0\n',
                '.globl _tls\n.comm _tls,24,3\n',
                '.globl _tls\n.set _tls,4096\n',
                '.data\n.globl _tls\n.weak_definition _tls\n_tls:.quad 0,0,0\n',
                '.data\n_impl:.quad 0,0,0\n.globl _tls\n.set _tls,_impl\n',
            ]
            for definition in definitions:
                obj = self.obj('kind', '.text\n.globl _get\n_get:' + code + '\n' + definition,
                               arch + '-apple-macos11')
                for reference in [False, True]:
                    result, _ = self.link('ld64.lld', [obj], self.flags(arch), reference=reference, output='kind-out')
                    self.assertNotEqual(result.returncode, 0, (arch, definition, reference))
                    self.assertNotIn(b'panicked', result.stderr)
                result, partial = self.link('ld64.lld', [obj], ['-r', '-arch', arch], output='kind-partial')
                self.assertEqual(result.returncode, 0, result.stderr)
                result, _ = self.link('ld64.lld', [partial], self.flags(arch), output='kind-final')
                self.assertNotEqual(result.returncode, 0)

    def test_f70_frame_types_partial_and_warm(self):
        for arch in ['arm64', 'x86_64']:
            first = self.obj('first', '.text\n.globl _first\n_first:\n.cfi_startproc\n.cfi_escape 0x16,0,1,0x30\nret\n.cfi_endproc\n', arch + '-apple-macos11')
            second = self.obj('second', '.text\n.globl _second\n_second:\n.cfi_startproc\n.cfi_escape 0x16,0,1,0x30\nret\n.cfi_endproc\n', arch + '-apple-macos11')
            original = second.read_bytes()
            for kind in [0xb, 2, 0]:
                data = bytearray(original)
                at = 32
                found_frame = False
                for _ in range(struct.unpack_from('<I', data, 16)[0]):
                    cmd, size = struct.unpack_from('<II', data, at)
                    if cmd == 0x19:
                        for i in range(struct.unpack_from('<I', data, at + 64)[0]):
                            row = at + 72 + 80 * i
                            if data[row:row + 16].split(b'\0', 1)[0] == b'__eh_frame':
                                found_frame = True
                                flags = struct.unpack_from('<I', data, row + 64)[0]
                                struct.pack_into('<I', data, row + 64, flags & ~255 | kind)
                    at += size
                self.assertTrue(found_frame, (arch, 'assembler did not emit __eh_frame'))
                second.write_bytes(data)
                result, _ = self.link('ld64.lld', [first, second], self.flags(arch), reference=True, output='reference')
                image, _ = self.compare('ld64.lld', [first, second], self.flags(arch), success=kind in [0, 0xb])
                if kind in [0, 0xb]:
                    self.assertTrue(any(name[1] in ['__eh_frame', '__unwind_info'] for name in macho(image)['sections']))
                    self.assertIn(b'FDE', self.checked(['llvm-dwarfdump', '--eh-frame', image]))
                    result, partial = self.link('ld64.lld', [first, second], ['-r', '-arch', arch], output='partial.o')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(struct.unpack_from('<I', partial.read_bytes(), 12)[0], 1)
                    self.assertIn(b'FDE', self.checked(['llvm-dwarfdump', '--eh-frame', partial]))
                    final, _ = self.link('ld64.lld', [partial], self.flags(arch), output='staged')
                    self.assertEqual(final.returncode, 0, final.stderr)

    def test_f72_platform_and_no_version_transitions(self):
        for arch in ['arm64', 'x86_64']:
            for triple in [arch + '-apple-macos11', arch + '-apple-ios14', arch + '-apple-macos11']:
                obj = self.obj('platform', '.text\n.globl _platform\n_platform:ret\n', triple)
                reference, ref = self.link('ld64.lld', [obj], self.flags(arch), reference=True, output='reference')
                image, _ = self.compare('ld64.lld', [obj], self.flags(arch), success=reference.returncode == 0)
                if reference.returncode == 0:
                    self.assertEqual([struct.unpack_from('<III', x[1], 8) for x in macho(image)['commands'] if x[0] == 0x32],
                                     [struct.unpack_from('<III', x[1], 8) for x in macho(ref)['commands'] if x[0] == 0x32])
            data = bytearray(obj.read_bytes())
            count, size = struct.unpack_from('<II', data, 16)
            at = 32
            for _ in range(count):
                cmd, length = struct.unpack_from('<II', data, at)
                if cmd in [0x24, 0x25, 0x2f, 0x30, 0x32]:
                    data[at:32 + size] = data[at + length:32 + size] + bytes(length)
                    struct.pack_into('<II', data, 16, count - 1, size - length)
                    break
                at += length
            obj.write_bytes(data)
            reference, _ = self.link('ld64.lld', [obj], self.flags(arch), reference=True, output='reference')
            self.compare('ld64.lld', [obj], self.flags(arch), success=reference.returncode == 0)
            result, partial = self.link('ld64.lld', [obj], ['-r', '-arch', arch], output='partial.o')
            self.assertEqual(result.returncode, 0, result.stderr)
            result, _ = self.link('ld64.lld', [partial], self.flags(arch), output='staged')
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_f72_selected_archives_and_lto_platform_evidence(self):
        for arch in ['arm64', 'x86_64']:
            for lto in [False, True]:
                for os_target in ['macos11', 'ios14', 'macos11']:
                    source = self.root / 'platform.c'
                    source.write_text('int platform(void) { return 37; }\n')
                    obj = self.root / 'platform.o'
                    self.checked(['clang', '-target', arch + '-apple-' + os_target, '-c', source,
                                  *(['-flto'] if lto else []), '-o', obj])
                    archive = self.root / 'platform.a'
                    archive.unlink(missing_ok=True)
                    self.checked(['llvm-ar', 'rcs', archive, obj])
                    flags = self.flags(arch, ['-u', '_platform'])
                    result, _ = self.link('ld64.lld', [archive], flags, reference=True, output='reference')
                    self.compare('ld64.lld', [archive], flags, success=result.returncode == 0)


if __name__ == '__main__':
    unittest.main()
