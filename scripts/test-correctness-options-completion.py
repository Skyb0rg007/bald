#!/usr/bin/env python3
"""F38/F55/F64/F65/F66: stored policy, emitted values and edited publication."""
import itertools
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, macho

Audit.binary = Path(sys.argv.pop(1)).resolve()


def pe_values(path):
    data = path.read_bytes()
    nt = struct.unpack_from('<I', data, 60)[0]
    opt = nt + 24
    wide = struct.unpack_from('<H', data, opt)[0] == 0x20b
    base = struct.unpack_from('<Q' if wide else '<I', data, opt + (24 if wide else 28))[0]
    sizes = struct.unpack_from('<4Q' if wide else '<4I', data, opt + 72)
    alignments = struct.unpack_from('<II', data, opt + 32)
    return base, sizes, alignments


def dynamic(path):
    image = elf(path)
    row, data = image['sections']['.dynamic']
    width = 16 if image['bits'] == 64 else 8
    values = [struct.unpack_from(image['endian'] + ('qQ' if width == 16 else 'iI'), data, at)
              for at in range(0, len(data), width)]
    end = next(i for i, (tag, value) in enumerate(values) if tag == 0)
    assert all(pair == (0, 0) for pair in values[end:]), values
    strings = image['sections']['.dynstr'][1]
    result = []
    # Address tags vary with layout, but their targets must be in allocated
    # sections. String/flag tags have exact semantic values.
    string_tags = [1, 14, 15, 29, 0x7fffffff, 0x7ffffffd]
    exact_tags = [2, 8, 9, 10, 11, 16, 18, 19, 20, 22, 24, 30, 0x6ffffffb]
    for tag, value in values[:end]:
        if tag == 10:
            # Different string interning/suffix policies may reserve different
            # extents; each table must describe its own complete dynstr bytes.
            assert value == len(strings), (value, len(strings))
            continue
        if tag in string_tags:
            value = strings[value:strings.index(0, value)].decode()
        elif tag not in exact_tags:
            continue
        result.append((tag, value))
    return sorted(result), len(values) - end


class Options(Audit):
    def test_f66_warning_multiplicity_silence_fatal_and_replay(self):
        main = self.obj('warning-main', '.text\n.globl _start\n_start:call wa\ncall wb\nmov $60,%eax\nxor %edi,%edi\nsyscall\n')
        providers = [self.obj(name, f'.text\n.globl {name}\n{name}:ret\n'
                             f'.section .gnu.warning.{name}\n.asciz "audit repeated warning"\n')
                     for name in ['wa', 'wb']]
        for flavor in ['bald', 'ld.lld']:
            for policy in [[], [], ['--no-warnings'], ['--no-warnings'],
                           ['--fatal-warnings'], ['--fatal-warnings'], [], []]:
                reference, _ = self.link(flavor, [main, *providers], policy, reference=True, output='reference')
                retained, _ = self.link(flavor, [main, *providers], policy, warm=True)
                self.assertEqual(retained.returncode == 0, reference.returncode == 0,
                                 (flavor, policy, retained.stderr, reference.stderr))
                self.assertEqual(retained.stderr.count(b'audit repeated warning'),
                                 reference.stderr.count(b'audit repeated warning'), (flavor, policy, retained.stderr))

    def test_f65_nested_response_script_scope_and_conditional_dso(self):
        start = self.obj('start', '.text\n.globl _start\n_start:mov foo(%rip),%edi;mov $60,%eax;syscall\n')
        archive_obj = self.obj('archive', '.data\n.globl foo\n.type foo,@object\n.size foo,4\nfoo:.long 37\n')
        shared_obj = self.obj('shared', '.data\n.globl foo\n.type foo,@object\n.size foo,4\nfoo:.long 53\n')
        other = self.obj('other', '.data\n.globl bar\nbar:.long 7\n')
        self.checked(['llvm-ar', 'rcs', self.root / 'libfoo.a', archive_obj])
        for obj, name in [(shared_obj, 'foo'), (other, 'bar')]:
            result, _ = self.link('bald', [obj], ['-shared', '-soname', f'lib{name}.so'], output=f'lib{name}.so')
            self.assertEqual(result.returncode, 0, result.stderr)
        script = self.root / 'inputs.ld'
        script.write_text('GROUP ( -lfoo )\n')
        for flavor in ['bald', 'ld.lld']:
            for scoped in [True, False, True]:
                tokens = [str(start), '-L', str(self.root), '--push-state', '--no-as-needed', '--push-state',
                          *(['-Bstatic', '--whole-archive'] if scoped else ['-Bdynamic']),
                          str(script), '--pop-state', '-lbar', '--pop-state']
                response = self.root / 'scope.rsp'
                response.write_text('\n'.join(tokens))
                base = ['--dynamic-linker', '/lib64/ld-linux-x86-64.so.2', '-rpath', str(self.root)]
                semantic = []
                for expansion in [tokens, ['@' + str(response)]]:
                    flags = [*base, *expansion]
                    reference, ref = self.link(flavor, [], flags, reference=True, output='reference')
                    self.assertEqual(reference.returncode, 0, reference.stderr)
                    output, _ = self.compare(flavor, [], flags)
                    expected = 37 if scoped else 53
                    self.assertEqual(self.tool([ref]).returncode, expected)
                    self.assertEqual(self.tool([output]).returncode, expected)
                    needed = [value for tag, value in dynamic(output)[0] if tag == 1]
                    self.assertEqual(needed, ['libbar.so'] if scoped else ['libbar.so', 'libfoo.so'])
                    semantic.append(needed)
                self.assertEqual(*semantic)

    def test_f66_waived_failure_cannot_poison_restored_or_null_output(self):
        source = '.text\n.globl _start\n_start:mov $60,%eax;mov $37,%edi;syscall\n'
        for flavor in ['bald', 'ld.lld']:
            for waived in [False, True]:
                for broken in [False, True, False, False]:
                    obj = self.obj('diagnostic', source + ('.data\n.quad missing\n' if broken else ''))
                    flags = [*(['--noinhibit-exec'] if waived else []), '-Map', str(self.root / 'out.map')]
                    reference, ref = self.link(flavor, [obj], flags, reference=True, output='reference')
                    warm, out = self.link(flavor, [obj], flags, warm=True)
                    fresh, cold = self.link(flavor, [obj], [*flags, '--incremental'], output='fresh/out')
                    self.assertEqual(warm.returncode == 0, reference.returncode == 0,
                                     (flavor, waived, broken, warm.stderr, reference.stderr))
                    self.assertEqual(warm.returncode, fresh.returncode)
                    self.assertEqual(b'missing' in warm.stderr, broken)
                    if warm.returncode == 0:
                        self.assertEqual(out.read_bytes(), cold.read_bytes())
                    if not broken:
                        self.assertEqual(self.tool([out]).returncode, 37)
                        self.assertNotIn(b'missing', (self.root / 'out.map').read_bytes())

    def test_f55_pe_radix_pair_width_and_response_values(self):
        for target in ['x86_64-windows-msvc', 'i686-windows-msvc', 'aarch64-windows-msvc']:
            entry = '_entry' if target.startswith('i686') else 'entry'
            obj = self.obj('entry', f'.text\n.globl {entry}\n{entry}:ret\n', target)
            flags = ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/timestamp:0',
                     *(['/safeseh:no'] if target.startswith('i686') else [])]
            for token, value in [('65536', 65536), ('0200000', 65536), ('0x10000', 65536),
                                  ('0b10000000000000000', 65536), ('0o200000', 65536)]:
                for option in ['stack', 'heap']:
                    args = [*flags, f'/{option}:{token},0x1000']
                    reference, ref = self.link('lld-link', [obj], args, reference=True, output='reference.exe')
                    result, out = self.link('lld-link', [obj], args, output='numeric.exe')
                    self.assertEqual(reference.returncode, 0, reference.stderr)
                    self.assertEqual(result.returncode, reference.returncode, (target, args, result.stderr, reference.stderr))
                    if result.returncode == 0:
                        self.assertEqual(pe_values(out), pe_values(ref))
                        self.assertEqual(pe_values(out)[1][0 if option == 'stack' else 2], value)
                    response = self.root / 'numeric.rsp'
                    response.write_text('\n'.join(args))
                    result, out = self.link('lld-link', [obj], ['@' + str(response)], output='response.exe')
                    self.assertEqual(result.returncode, reference.returncode, result.stderr)
                    if result.returncode == 0:
                        self.assertEqual(pe_values(out), pe_values(ref))
            for token in ['', '0x', '0b', '0o', '-1', '+1', '08', '1K', ' 1', '18446744073709551616']:
                for option in ['stack', 'heap', 'base', 'align', 'filealign']:
                    args = [*flags, f'/{option}:{token}']
                    reference, _ = self.link('lld-link', [obj], args, reference=True, output='reference.exe')
                    result, _ = self.link('lld-link', [obj], args, output='numeric.exe')
                    self.assertEqual(result.returncode == 0, reference.returncode == 0,
                                     (target, option, token, result.stderr, reference.stderr))
                    self.assertNotIn(b'panicked', result.stderr)
            for reserve, commit in [(4096, 8192), (0, 0), (2**32-1, 4096), (2**32, 4096), (2**64-1, 4096),
                                    (65536, 2**32-1), (65536, 2**32)]:
                for option in ['stack', 'heap']:
                    args = [*flags, f'/{option}:{reserve},{commit}']
                    reference, ref = self.link('lld-link', [obj], args, reference=True, output='reference.exe')
                    result, out = self.link('lld-link', [obj], args, output='numeric.exe')
                    if target.startswith('i686') and max(reserve, commit) > 2**32-1:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn(('/' + option.upper()).encode(), result.stderr)
                        self.assertNotIn(b'internal-invariant', result.stderr)
                        self.assertEqual(pe_values(ref)[1][0 if option == 'stack' else 2], reserve & (2**32-1))
                        continue
                    self.assertEqual(result.returncode == 0, reference.returncode == 0,
                                     (target, args, result.stderr, reference.stderr))
                    if result.returncode == 0:
                        self.assertEqual(pe_values(out), pe_values(ref))

    def test_f55_page_alignment_and_macho_address_grammars(self):
        obj = self.obj('elf-entry', '.text\n.globl _start\n_start:ret\n')
        for flavor in ['bald', 'ld.lld']:
            for spelling in ['4096', '010000', '0x1000', '0', '3', '-1', '+4096', '0x', '18446744073709551616']:
                flags = ['-z', 'max-page-size=' + spelling]
                reference, ref = self.link(flavor, [obj], flags, reference=True, output='reference')
                result, output = self.link(flavor, [obj], flags)
                if flavor == 'bald' and spelling in ['0', '+4096']:
                    # GNU accepts zero page size and a leading plus. Bald's
                    # documented subset requires positive unsigned powers of 2.
                    self.assertEqual(reference.returncode, 0)
                    self.assertNotEqual(result.returncode, 0)
                    continue
                self.assertEqual(result.returncode == 0, reference.returncode == 0,
                                 (flavor, spelling, result.stderr, reference.stderr))
                if result.returncode == 0:
                    self.assertEqual([row[7] for row in elf(output)['programs'] if row[0] == 1],
                                     [row[7] for row in elf(ref)['programs'] if row[0] == 1])
        for arch in ['arm64', 'x86_64']:
            obj = self.obj('macho-entry', '.text\n.globl _entry\n_entry:ret\n', arch + '-apple-macos11')
            for spelling in ['100000000', '0x100000000', '0100000000', '0x', '-1', '10000000000000000']:
                flags = ['-arch', arch, '-dylib', '-platform_version', 'macos', '11', '11',
                         '-no_uuid', '-seg1addr', spelling]
                reference, ref = self.link('ld64.lld', [obj], flags, reference=True, output='reference')
                result, output = self.link('ld64.lld', [obj], flags)
                # Pinned ld64.lld ignores this option, including bad numbers.
                self.assertIn(b'not yet implemented', reference.stderr)
                self.assertEqual(result.returncode == 0, spelling not in ['0x', '-1', '10000000000000000'],
                                 (arch, spelling, result.stderr))
                if result.returncode == 0:
                    def segments(path):
                        return [(data[8:24], struct.unpack_from('<QQ', data, 24))
                                for command, data in macho(path)['commands'] if command == 0x19]
                    # Compare preferred segment addresses; layout sizes differ.
                    text = next(values[0] for name, values in segments(output) if name.startswith(b'__TEXT\0'))
                    self.assertEqual(text, int(spelling, 16))

    def test_f55_pe_base_alignment_and_narrowing_boundaries(self):
        for target in ['x86_64-windows-msvc', 'i686-windows-msvc', 'aarch64-windows-msvc']:
            entry = '_entry' if target.startswith('i686') else 'entry'
            obj = self.obj('header', f'.text\n.globl {entry}\n{entry}:ret\n', target)
            base = ['/entry:entry', '/subsystem:console', '/nodefaultlib', '/timestamp:0',
                    *(['/safeseh:no'] if target.startswith('i686') else [])]
            for option, values in [('base', [65536, 0x7fff0000, 0xffff0000, 2**32, 2**64-65536]),
                                   ('align', [1, 512, 4096, 65536, 0, 3, 2**32]),
                                   ('filealign', [1, 512, 4096, 65536, 0, 3, 65537, 2**32])]:
                for value in values:
                    flags = [*base, f'/{option}:{value}']
                    if option in ['align', 'filealign'] and value in [1, 512, 4096, 65536]:
                        flags.append(f'/{"filealign" if option == "align" else "align"}:{value}')
                    reference, ref = self.link('lld-link', [obj], flags, reference=True, output='reference.exe')
                    result, out = self.link('lld-link', [obj], flags, output='header.exe')
                    if option in ['align', 'filealign'] and value == 2**32:
                        # Pinned LLD may truncate to a zero 32-bit header field.
                        # Bald refuses the narrowing instead of emitting it.
                        self.assertNotEqual(result.returncode, 0)
                        if reference.returncode == 0:
                            self.assertEqual(pe_values(ref)[2][0 if option == 'align' else 1], 0)
                        continue
                    if target.startswith('i686') and option == 'base' and value > 2**32-1:
                        self.assertNotEqual(result.returncode, 0)
                        if reference.returncode == 0:
                            self.assertEqual(pe_values(ref)[0], value & (2**32-1))
                        continue
                    self.assertEqual(result.returncode == 0, reference.returncode == 0,
                                     (target, option, value, result.stderr, reference.stderr))
                    if result.returncode == 0:
                        self.assertEqual(pe_values(out), pe_values(ref))

    def test_f64_option_algebra_and_capacity_edits(self):
        obj = self.obj('dynamic', '.text\n.globl answer\n.type answer,@function\nanswer:mov $37,%eax;ret\n'
                       '.section .sentinel,"aw"\n.byte 0xa5,0x5a,0x37,0x13\n')
        for flavor in ['bald', 'ld.lld']:
            for now, symbolic, spare in itertools.product([False, True], [False, True], [0, 1, 5] if flavor == 'bald' else [None]):
                for rpath in [False, True, False]:
                    flags = ['-shared', '--hash-style=both', '-z', 'now' if now else 'lazy',
                             *([f'--spare-dynamic-tags={spare}'] if spare is not None else []), *(['-Bsymbolic'] if symbolic else []),
                             *(['-rpath', '/audit/path'] if rpath else [])]
                    reference, ref = self.link(flavor, [obj], flags, reference=True, output='reference.so')
                    self.assertEqual(reference.returncode, 0, reference.stderr)
                    image, _ = self.compare(flavor, [obj], flags)
                    actual, padding = dynamic(image)
                    expected, reference_padding = dynamic(ref)
                    self.assertEqual(actual, expected, (flavor, flags))
                    if spare is not None:
                        self.assertEqual(padding, reference_padding)
                    else:
                        # Bald retains five spare NULL slots by default; LLD
                        # uses none. Every reserved slot must still be zero.
                        self.assertEqual((padding, reference_padding), (6, 1))
                    self.assertEqual(elf(image)['sections']['.sentinel'][1], b'\xa5\x5a\x37\x13')
                    self.checked(['python3', '-c', 'import ctypes,sys; assert ctypes.CDLL(sys.argv[1]).answer() == 37', image])

    def test_f64_dependencies_versions_filter_auxiliary_and_capacity_boundary(self):
        obj = self.obj('algebra', '.text\n.globl answer\n.type answer,@function\nanswer:mov $37,%eax;ret\n'
                       '.section .sentinel,"aw"\n.byte 0xa5,0x5a,0x37,0x13\n')
        dep = self.obj('dependency', '.text\n.globl dependency\n.type dependency,@function\ndependency:ret\n')
        result, library = self.link('bald', [dep], ['-shared', '-soname', 'dependency.so'], output='dependency.so')
        self.assertEqual(result.returncode, 0, result.stderr)
        versions = self.root / 'versions.ld'
        versions.write_text('V1 { global: answer; local: *; };\n')
        histories = [(False, [], 0),
                     (True, ['-z', 'now', '-Bsymbolic', '--filter=/audit/filter.so',
                             '--auxiliary=/audit/aux.so', '--version-script=' + str(versions)], 0),
                     (True, ['-z', 'now'], 1), (False, [], 0)]
        for flavor in ['bald', 'ld.lld']:
            for dependency, options, spare in histories:
                flags = ['-shared', '-soname', 'audit.so', '--hash-style=both', '-rpath', str(self.root), *options,
                         *([f'--spare-dynamic-tags={spare}'] if flavor == 'bald' else []),
                         *(['--no-as-needed', str(library)] if dependency else [])]
                reference, ref = self.link(flavor, [obj], flags, reference=True, output='reference.so')
                self.assertEqual(reference.returncode, 0, reference.stderr)
                output, _ = self.compare(flavor, [obj], flags)
                self.assertEqual(dynamic(output)[0], dynamic(ref)[0], (flavor, options))
                self.assertEqual(elf(output)['sections']['.sentinel'][1], b'\xa5\x5a\x37\x13')
                if not any(option.startswith('--filter') for option in options):
                    self.checked(['python3', '-c', 'import ctypes,sys; assert ctypes.CDLL(sys.argv[1]).answer() == 37', output])

    def test_f38_alias_extent_edits_match_fresh_and_reference(self):
        obj = self.obj('entry', '.text\n.globl _start\n_start:mov $60,%eax;mov $23,%edi;syscall\n'
                       '.data\n.quad 0x13575aa5\n')
        alias = self.root / 'aliases.ld'
        alias.write_text('REGION_ALIAS("a0", ram)\n' + ''.join(f'REGION_ALIAS("a{i}", a{i-1})\n' for i in range(1, 129)))
        for flavor in ['bald', 'ld.lld']:
            for origin in [0x500000, 0x600000, 0x500000]:
                script = self.root / 'regions.ld'
                script.write_text('MEMORY { rom (rx) : ORIGIN = 0x400000, LENGTH = 64K ram (rw) : ORIGIN = 0x500000, LENGTH = 64K }\n'
                    'INCLUDE aliases.ld\n' + f'MEMORY {{ a128 (rw) : ORIGIN = {origin}, LENGTH = 64K }}\n' +
                    'SECTIONS { .text : { *(.text) } > rom .data : { *(.data) } > a128 AT> rom '
                    'origin = ORIGIN(ram); alias_origin = ORIGIN(a128); }')
                flags = ['-T', str(script)]
                reference, ref = self.link(flavor, [obj], flags, reference=True, output='reference')
                if flavor == 'ld.lld':
                    # LLD rejects MEMORY redeclaration even through an alias;
                    # GNU updates the existing canonical region.
                    self.assertNotEqual(reference.returncode, 0)
                    reference, ref = self.link('bald', [obj], flags, reference=True, output='reference')
                self.assertEqual(reference.returncode, 0, reference.stderr)
                image, _ = self.compare(flavor, [obj], flags)
                self.assertEqual(elf(image)['sections']['.data'][0][3], origin)
                self.assertEqual(elf(image)['sections']['.data'][0][3], elf(ref)['sections']['.data'][0][3])
                self.assertEqual(self.tool([image]).returncode, 23)


if __name__ == '__main__':
    unittest.main()
