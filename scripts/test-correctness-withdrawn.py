#!/usr/bin/env python3
"""Regressions for findings previously withdrawn from the correctness count."""
from pathlib import Path
import json
import struct
import sys
import unittest

from correctness_completion_support import Audit, macho
from correctness_elf_support import Elf


class Withdrawn(Audit):
    def test_f759_named_unreferenced_merge_inputs_are_collected(self):
        source = '.text\n.globl _start\n_start: leaq live_string(%rip), %rax\n'
        source += 'movl live_number(%rip), %edi\nmovl $60, %eax\nsyscall\n'
        source += '.globl live_string, live_number\n'
        source += '.section .rodata.str.live,"aMS",@progbits,1\nlive_string: .asciz "live"\n'
        source += '.section .rodata.cst8.live,"aM",@progbits,8\nlive_number: .quad 7\n'
        source += '.section .rodata.str.dead,"aMS",@progbits,1\ndead_local: .asciz "DEAD-NAMED-STRING"\n'
        source += '.globl dead_global\n.hidden dead_global\ndead_global: .asciz "DEAD-GLOBAL-STRING"\n'
        source += '.section .rodata.cst8.dead,"aM",@progbits,8\ndead_constant: .quad 0x123456789abcdef0\n'
        source += '.section .note.GNU-stack,"",@progbits\n'
        obj = self.obj('merge', source)
        for flavor in ['bald', 'ld.lld']:
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], ['--gc-sections', '-e', '_start'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                elf = Elf(image)
                rodata = elf.section_bytes(elf.sections['.rodata'])
                self.assertNotIn(b'DEAD-', rodata, (flavor, reference))
                self.assertNotIn(struct.pack('<Q', 0x123456789abcdef0), rodata)
                if not reference or flavor == 'ld.lld':
                    for name in ['dead_local', 'dead_global', 'dead_constant']:
                        self.assertNotIn(name, elf.symbols())
                self.assertEqual(self.tool([image]).returncode, 7)
            for _ in range(2):
                self.compare(flavor, [obj], ['--gc-sections', '-e', '_start'])
            result, image = self.link(flavor, [obj], ['-e', '_start'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('dead_global', Elf(image).symbols())

    def test_f759_live_merge_sections_keep_neighbors_but_dead_sections_are_collected(self):
        for value in ['A', 'B']:
            source = '.text\n.globl _start\n_start: movzbl live(%rip), %edi\nmovl $60, %eax\nsyscall\n'
            source += '.section .rodata.str,"aMS",@progbits,1\n.globl live\n'
            source += f'live: .asciz "{value}"\ndead_local: .asciz "DROP-SAME-INPUT"\n'
            source += '.section .rodata.str.dead,"aMS",@progbits,1\n'
            source += 'wholly_dead: .asciz "DROP-WHOLE-INPUT"\n'
            source += '.section .debug_info,"",@progbits\n.quad dead_local, wholly_dead\n'
            source += '.section .note.GNU-stack,"",@progbits\n'
            obj = self.obj('same', source)
            for flavor in ['bald', 'ld.lld']:
                flags = ['--gc-sections', '-e', '_start']
                for reference in [True, False]:
                    if reference:
                        result, image = self.link(flavor, [obj], flags, reference=True)
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        image, _ = self.compare(flavor, [obj], flags)
                    elf = Elf(image)
                    # Bald follows GNU's whole-section merge GC in both
                    # personalities; pinned LLD alone collects live-section pieces.
                    whole_section = flavor == 'bald' or not reference
                    strings = elf.section_bytes(elf.sections['.rodata']).split(b'\0')
                    expected = [value.encode(), b'DROP-SAME-INPUT'] if whole_section else [value.encode()]
                    self.assertEqual(sorted(strings), sorted([*expected, b'']))
                    symbols = elf.symbols()
                    self.assertEqual('dead_local' in symbols, whole_section)
                    self.assertNotIn('wholly_dead', symbols)
                    self.assertEqual(self.tool([image]).returncode, ord(value))
                    # Whole-section outputs retain the precise local target.
                    # LLD maps this omitted fragment's section-relative debug
                    # relocation to the surviving section's start instead.
                    self.assertEqual(struct.unpack('<2Q', elf.section_bytes(elf.sections['.debug_info'])),
                                     (symbols['dead_local' if whole_section else 'live'][0], 0),
                                     (flavor, reference, symbols))

    def test_f759_explicit_and_exported_merge_roots_survive(self):
        source = '.text\n.globl _start\n_start: movl $7, %edi\nmovl $60, %eax\nsyscall\n'
        source += '.section .rodata.named,"aMS",@progbits,1\n.globl named\nnamed: .asciz "KEEP-NAMED"\n'
        source += '.section .rodata.dead,"aMS",@progbits,1\n.hidden dead\n.globl dead\n'
        source += 'dead: .asciz "DROP-NAMED"\n.section .note.GNU-stack,"",@progbits\n'
        obj = self.obj('roots', source)
        for flavor in ['bald', 'ld.lld']:
            for extra in [['-u', 'named'], ['-pie', '--export-dynamic-symbol=named'], ['-shared']]:
                flags = ['--gc-sections', '-e', '_start', *extra]
                for reference in [True, False]:
                    result, image = self.link(flavor, [obj], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    elf = Elf(image)
                    self.assertIn('named', elf.symbols(), (flavor, extra, reference))
                    self.assertEqual(elf.bytes_at(elf.symbols()['named'][0], 11), b'KEEP-NAMED\0')
                    self.assertNotIn(b'DROP-NAMED', elf.section_bytes(elf.sections['.rodata']), (flavor, reference))
                self.compare(flavor, [obj], flags)
            script = self.root / 'keep.ld'
            script.write_text('SECTIONS { . = 0x400000; .text : { *(.text) } '
                              '.rodata : { KEEP(*(.rodata.named)) *(.rodata.dead) } }')
            for reference in [True, False]:
                result, image = self.link(flavor, [obj], ['--gc-sections', '-e', '_start', '-T', script],
                                          reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('named', Elf(image).symbols())

    def test_f761_x86_section_relocations_keep_only_reached_literals(self):
        base = ['-arch', 'x86_64', '-platform_version', 'macos', '13', '13', '-dylib',
                '-install_name', '/usr/lib/libtest.dylib', '-exported_symbol', '_live']
        for reverse in [False, True]:
            source = '.text\n.globl _live, _dead\n_live:\nleaq Llive(%rip), %rax\n'
            source += 'cmpb $5, Llive(%rip)\nmovsd Lnumber(%rip), %xmm0\nret\n'
            source += '_dead:\nleaq Ldead(%rip), %rax\nmovsd Lunused(%rip), %xmm0\nret\n'
            strings = ['Llive: .asciz "live"', 'Ldead: .asciz "DEAD-LITERAL"']
            numbers = ['Lnumber: .quad 0x400921fb54442d18', 'Lunused: .quad 0x4005bf0a8b145769']
            if reverse:
                strings.reverse()
                numbers.reverse()
            literals = '.section __TEXT,__cstring,cstring_literals\n' + '\n'.join(strings) + '\n'
            literals += '.section __TEXT,__literal8,8byte_literals\n.p2align 3\n' + '\n'.join(numbers) + '\n'
            source = literals + source if reverse else source + literals
            source += '\n.subsections_via_symbols\n'
            obj = self.obj('literals', source, 'x86_64-apple-macos')
            for reference in [True, False]:
                result, image = self.link('ld64.lld', [obj], [*base, '-dead_strip'], reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                parsed = macho(image)
                literal = '__literals' if reference else '__literal8'
                self.assertEqual(parsed['sections'][('__TEXT', '__cstring')][3], b'live\0')
                self.assertEqual(parsed['sections'][('__TEXT', literal)][3],
                                 struct.pack('<Q', 0x400921fb54442d18))
                addr, _, _, text = parsed['sections'][('__TEXT', '__text')]
                for field, next_pc, key in [(3, 7, '__cstring'), (9, 14, '__cstring'),
                                            (18, 22, literal)]:
                    target = addr + next_pc + struct.unpack_from('<i', text, field)[0]
                    self.assertEqual(target, parsed['sections'][('__TEXT', key)][0])
            for _ in range(2):
                self.compare('ld64.lld', [obj], [*base, '-dead_strip'])
            result, image = self.link('ld64.lld', [obj], base)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn(b'DEAD-LITERAL', macho(image)['sections'][('__TEXT', '__cstring')][3])

    def test_f761_fixed_width_literal_boundaries(self):
        base = ['-arch', 'x86_64', '-platform_version', 'macos', '13', '13', '-dylib',
                '-dead_strip', '-exported_symbol', '_live', '-install_name', '/usr/lib/libtest.dylib']
        for width, kind, instruction in [(4, '4byte_literals', 'movss'),
                                         (8, '8byte_literals', 'movsd'),
                                         (16, '16byte_literals', 'movups')]:
            keep = bytes(range(16, 16 + width))
            dead = bytes(range(32, 32 + width))
            data = '.byte ' + ','.join(map(str, keep + dead))
            obj = self.obj('fixed', '.text\n.globl _live\n_live:\n'
                           f'{instruction} Lvalue(%rip), %xmm0\nret\n'
                           f'.section __TEXT,__literal{width},{kind}\nLvalue:\n{data}\n'
                           '.subsections_via_symbols\n', 'x86_64-apple-macos')
            for reference in [True, False]:
                result, image = self.link('ld64.lld', [obj], base, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                name = '__literals' if reference else f'__literal{width}'
                self.assertEqual(macho(image)['sections'][('__TEXT', name)][3], keep)

    def test_f908_unsafe_dylibs_obey_fatal_warnings(self):
        obj = self.obj('lib', '.globl _f\n_f: ret\n', 'arm64-apple-macos')
        base = ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-dylib',
                '-install_name', '/usr/lib/libtest.dylib']
        for safe in [False, True]:
            flags = ['-application_extension'] if safe else []
            result, path = self.link('ld64.lld', [obj], [*base, *flags],
                                     output='library.dylib', reference=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            yaml = self.root / 'library.tbd'
            yaml.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n'
                            'install-name: /usr/lib/libinput.dylib\n'
                            + ('' if safe else 'flags: [ not_app_extension_safe ]\n') + '...\n')
            js = self.root / 'library.json.tbd'
            js.write_text(json.dumps({'tapi_tbd_version': 5, 'main_library': {
                'target_info': [{'target': 'arm64-macos'}],
                'install_names': [{'name': '/usr/lib/libinput.dylib'}],
                'flags': [{'attributes': [] if safe else ['not_app_extension_safe']}],
            }}))
            for library in [path, yaml, js]:
                flags = [*base, '-application_extension']
                for reference in [True, False]:
                    result, _ = self.link('ld64.lld', [library], flags, reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(b'unsafe dylib' in result.stderr, not safe, result.stderr)
                    result, _ = self.link('ld64.lld', [library], [*flags, '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode == 0, safe, result.stderr)
                for _ in range(2):
                    _, warning = self.compare('ld64.lld', [library], flags)
                    self.assertEqual('unsafe dylib' in warning, not safe, warning)

    def test_f908_invalid_directive_versions_obey_fatal_warnings(self):
        base = ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-dylib',
                '-install_name', '/usr/lib/libtest.dylib']
        for directive, field in [
            ('$ld$install_name$osBAD$/new', 'os'),
            ('$ld$previous$/old$$1$BAD$14$_f$', 'start'),
            ('$ld$previous$/old$$1$10$BAD$_f$', 'end'),
            ('$ld$previous$/old$BAD$1$10$14$_f$', 'compatibility'),
            ('$ld$hide$osBAD$_f', 'hidden'),
            ('$ld$previous$/old$BAD$2$10$14$_f$', None),
            ('$ld$previous$/old$BAD$1$14$15$_f$', None),
            ('$ld$install_name$os12$/new', None),
        ]:
            stub = self.root / 'directive.tbd'
            stub.write_text('--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos ]\n'
                            'install-name: /usr/lib/libinput.dylib\nexports:\n'
                            f"  - targets: [ arm64-macos ]\n    symbols: [ '{directive}' ]\n...\n")
            for reference in [True, False]:
                for fatal in [False, True]:
                    result, _ = self.link('ld64.lld', [stub],
                                          [*base, *(['-fatal_warnings'] if fatal else [])],
                                          reference=reference)
                    self.assertEqual(result.returncode == 0, not (fatal and field),
                                     (directive, reference, result.stderr))
                    if field:
                        self.assertIn(f'failed to parse {field} version'.encode(), result.stderr)
            for _ in range(2):
                _, warning = self.compare('ld64.lld', [stub], base)
                self.assertEqual('failed to parse' in warning, field is not None)

    def test_f908_objc_imageinfo_warns_and_normalizes(self):
        base = ['-arch', 'arm64', '-platform_version', 'macos', '13', '13', '-dylib',
                '-install_name', '/usr/lib/libtest.dylib']
        for record, warning in [('.byte 0', b'invalid __objc_imageinfo size'),
                                ('.long 1, 0', b'invalid __objc_imageinfo version'),
                                ('.long 0, 64', None)]:
            obj = self.obj('info', '.section __DATA,__objc_imageinfo,regular,no_dead_strip\n'
                           + record + '\n', 'arm64-apple-macos')
            for reference in [True, False]:
                result, image = self.link('ld64.lld', [obj], base, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                if warning:
                    self.assertIn(warning, result.stderr)
                data = next(value[3] for key, value in macho(image)['sections'].items()
                            if key[1] == '__objc_imageinfo')
                self.assertEqual(len(data), 8)
                self.assertEqual(data, bytes(8) if warning else bytes([0, 0, 0, 0, 64, 0, 0, 0]))
                result, _ = self.link('ld64.lld', [obj], [*base, '-fatal_warnings'], reference=reference)
                self.assertEqual(result.returncode == 0, warning is None, result.stderr)

    def test_f908_private_exports_obey_fatal_warnings(self):
        for arch, target in [('x86_64', 'x86_64-apple-macos'), ('arm64', 'arm64-apple-macos')]:
            obj = self.obj('hidden', '.globl _private\n.private_extern _private\n_private: ret\n', target)
            public = self.obj('public', '.globl _public\n_public: ret\n', target)
            base = ['-arch', arch, '-platform_version', 'macos', '13', '13', '-dylib',
                    '-install_name', '/usr/lib/libtest.dylib']
            flags = [*base, '-exported_symbol', '_private']
            for reference in [True, False]:
                result, _ = self.link('ld64.lld', [obj], flags, reference=reference)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(b'cannot export hidden symbol _private', result.stderr)
                result, _ = self.link('ld64.lld', [obj], [*flags, '-fatal_warnings'], reference=reference)
                self.assertNotEqual(result.returncode, 0, result.stderr)
                for objects, exports in [([obj], []), ([public], ['-exported_symbol', '_public'])]:
                    result, _ = self.link('ld64.lld', objects, [*base, *exports, '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)
            for _ in range(2):
                _, warning = self.compare('ld64.lld', [obj], flags)
                self.assertIn('cannot export hidden symbol _private', warning)
                self.assertEqual(warning.count('cannot export hidden symbol _private'), 1)
            self.assertIn('null-link', self.routes[-1]['stderr'])
            self.compare('ld64.lld', [obj], [*flags, '-fatal_warnings'], success=False)
            hidden = self.obj('weak-hidden', '.globl _weak\n.weak_definition _weak\n'
                              '.private_extern _weak\n_weak: ret\n', target)
            visible = self.obj('weak-visible', '.globl _weak\n.weak_definition _weak\n'
                               '_weak: ret\n', target)
            for reference in [True, False]:
                for objects in [[hidden, visible], [visible, hidden]]:
                    result, _ = self.link('ld64.lld', objects,
                                          [*base, '-exported_symbol', '_weak', '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)

    def test_f908_ignored_options_obey_fatal_warnings(self):
        (self.root / 'libSystem.tbd').write_text(
            '--- !tapi-tbd\ntbd-version: 4\ntargets: [ arm64-macos, x86_64-macos ]\n'
            'install-name: /usr/lib/libSystem.B.dylib\n...\n')
        for arch, target in [('x86_64', 'x86_64-apple-macos'), ('arm64', 'arm64-apple-macos')]:
            obj = self.obj('main', '.globl _main\n_main: ret\n', target)
            base = ['-arch', arch, '-platform_version', 'macos', '13', '13', '-e', '_main',
                    '-L.', '-lSystem']
            for option, warning in [
                (['-mark_dead_strippable_dylib'], b'only has effect with -dylib'),
                (['-why_live', '_main'], b'no effect without -dead_strip'),
            ]:
                for reference in [True, False]:
                    with self.subTest(arch=arch, option=option, reference=reference):
                        result, _ = self.link('ld64.lld', [obj], [*base, *option], reference=reference)
                        self.assertEqual(result.returncode, 0, result.stderr)
                        self.assertIn(warning, result.stderr)
                        result, _ = self.link('ld64.lld', [obj], [*base, *option, '-fatal_warnings'],
                                              reference=reference)
                        self.assertNotEqual(result.returncode, 0, result.stderr)
                # Exercise repeated links and a fatal failure followed by recovery.
                self.compare('ld64.lld', [obj], [*base, *option])
                self.compare('ld64.lld', [obj], [*base, *option])
                self.compare('ld64.lld', [obj], [*base, *option, '-fatal_warnings'], success=False)
                self.compare('ld64.lld', [obj], [*base, *option])
            for flags in [
                ['-dylib', '-mark_dead_strippable_dylib'],
                ['-why_live', '_main', '-dead_strip'],
                [],
            ]:
                for reference in [True, False]:
                    result, _ = self.link('ld64.lld', [obj], [*base, *flags, '-fatal_warnings'],
                                          reference=reference)
                    self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    Withdrawn.binary = Path(sys.argv.pop(1)).resolve()
    unittest.main()
