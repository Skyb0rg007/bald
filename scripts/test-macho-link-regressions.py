#!/usr/bin/env -S uv run --managed-python --script
"""Ten Mach-O linking regressions, using real arm64 and x86-64 objects.

Usage: test-macho-link-regressions.py BALD [unittest options]
All ten tests fail against main at fd0f8d998. Requires clang and LLVM tools;
does not require an Apple SDK or runtime. LLD is an independent oracle for
symbol/ICF behavior; conflicting section kinds are rejected consistently with
Bald's existing -r policy, even though LLD also silently loses those bytes.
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
ARCHES = ('arm64', 'x86_64')
REFERENCE = reference_lld('ld64.lld')


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = {}
        self.segments = {}
        self.symbols = {}
        at = 32
        for _ in range(struct.unpack_from('<I', self.data, 16)[0]):
            cmd, size = struct.unpack_from('<II', self.data, at)
            if cmd == 0x19:
                name = self.data[at + 8:at + 24].rstrip(b'\0').decode()
                self.segments[name] = struct.unpack_from('<QQ', self.data, at + 24)
                for i in range(struct.unpack_from('<I', self.data, at + 64)[0]):
                    s = at + 72 + i * 80
                    sect = self.data[s:s + 16].rstrip(b'\0').decode()
                    seg = self.data[s + 16:s + 32].rstrip(b'\0').decode()
                    addr, length, offset = struct.unpack_from('<QQI', self.data, s + 32)
                    self.sections[seg, sect] = (addr, length, offset)
            elif cmd == 2:
                symoff, count, stroff, _ = struct.unpack_from('<IIII', self.data, at + 8)
                for i in range(count):
                    name, kind, _, _, value = struct.unpack_from('<IBBHQ', self.data, symoff + i * 16)
                    if not kind & 0xe0:
                        end = self.data.index(0, stroff + name)
                        self.symbols[self.data[stroff + name:end].decode()] = value
            at += size

    def read(self, address, fmt):
        for start, size, offset in self.sections.values():
            if start <= address < start + size:
                return struct.unpack_from(fmt, self.data, offset + address - start)[0]
        raise AssertionError(f'unmapped address {address:#x}')


class Linking(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-macho-regressions-')
        self.addCleanup(tmp.cleanup)
        self.directory = Path(tmp.name)
        self.env = dict(os.environ, BALD_CACHE='0', DEBUGINFOD_URLS='')
        self.serial = 0

    def run_tool(self, args, success=True, cache=False):
        result = subprocess.run(list(map(str, args)), capture_output=True, text=True,
                                env=dict(self.env, BALD_CACHE=str(self.directory / 'cache'))
                                if cache else self.env, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def cc(self, arch, name, source):
        path = self.directory / f'{arch}-{name}.s'
        path.write_text(source)
        obj = path.with_suffix('.o')
        self.run_tool(['clang', '-target', arch + '-apple-macos11', '-c', path, '-o', obj])
        return obj

    def main(self, arch):
        return self.cc(arch, 'main', '.text\n.globl _main\n_main:ret\n.subsections_via_symbols\n')

    def link(self, arch, objects, flags=(), *, success=True, reference=False,
             executable=False, cache=False, output=None):
        self.serial += 1
        output = output or self.directory / f'out-{self.serial}.dylib'
        args = [REFERENCE] if reference else [BINARY, '--no-fork', '--threads=1']
        args += ['-arch', arch, '-platform_version', 'macos', '11.0', '11.0']
        args += ['-e', '_main', '-static'] if executable else ['-dylib']
        result = self.run_tool([*args, '-o', output, *flags, *objects], success, cache)
        if not success:
            return result
        image = Image(output)
        image.stderr = result.stderr
        return image

    def test_forced_common_is_a_definition(self):
        for arch in ARCHES:
            main = self.main(arch)
            common = self.cc(arch, 'common', '.comm _common,8,3\n')
            for gc in [[], ['-dead_strip']]:
                for reference in [False, True]:
                    image = self.link(arch, [main, common], [*gc, '-u', '_common'],
                                      reference=reference)
                    self.assertIn('_common', image.symbols)
                    self.assertGreater(image.symbols['_common'], 0)

    def test_forced_boundaries_are_synthesized_without_input_symbols(self):
        for arch in ARCHES:
            main = self.main(arch)
            for name in ['section$start$__DATA$__created', 'section$end$__DATA$__created',
                         'segment$start$__DATA', 'segment$end$__DATA']:
                for reference in [False, True]:
                    image = self.link(arch, [main], ['-u', name], reference=reference)
                    self.assertIn('__DATA', image.segments)
                    if name.startswith('section$'):
                        self.assertEqual(image.sections['__DATA', '__created'][1], 0)

    def test_explicit_exports_extract_archive_members(self):
        for arch in ARCHES:
            main = self.main(arch)
            api = self.cc(arch, 'api', '.text\n.globl _api\n_api:ret\n')
            archive = self.directory / f'{arch}.a'
            self.run_tool(['llvm-ar', 'rcs', archive, api])
            for reference in [False, True]:
                image = self.link(arch, [main, archive], ['-exported_symbol', '_api'],
                                  reference=reference)
                self.assertIn('_api', image.symbols)

    def test_explicit_exports_root_executable_code(self):
        for arch in ARCHES:
            main = self.main(arch)
            api = self.cc(arch, 'api', '.text\n.globl _api\n_api:ret\n.subsections_via_symbols\n')
            for pattern in ['_api', '_ap*']:
                for reference in [False, True]:
                    image = self.link(arch, [main, api], ['-dead_strip', '-exported_symbol', pattern],
                                      executable=True, reference=reference)
                    self.assertIn('_api', image.symbols)

    def test_localized_dylib_code_can_be_dead_stripped(self):
        for arch in ARCHES:
            main = self.main(arch)
            call = 'bl' if arch == 'arm64' else 'callq'
            hidden = self.cc(arch, 'hidden', f'.text\n.globl _hidden\n_hidden:{call} _missing\n'
                             'ret\n.subsections_via_symbols\n')
            for flags in [['-unexported_symbol', '_hidden'], ['-exported_symbol', '_main']]:
                for reference in [False, True]:
                    image = self.link(arch, [main, hidden], ['-dead_strip', *flags],
                                      reference=reference)
                    self.assertNotIn('_hidden', image.symbols)
            # A changed object's new public names obey the same export roots
            # during a localized patch as during the initial full link.
            flags = ['--incremental', '--stats', '-adhoc_codesign', '-dead_strip',
                     '-exported_symbol', '_api*']
            output = self.directory / f'incremental-{arch}.dylib'
            padding = self.cc(arch, 'padding', '.text\n.globl _api_padding\n'
                              '_api_padding:.space 65536\n.subsections_via_symbols\n')
            obj = self.cc(arch, 'edit', '.text\n.globl _api\n_api:ret\n.subsections_via_symbols\n')
            self.link(arch, [padding, obj], flags, cache=True, output=output)
            obj = self.cc(arch, 'edit', '.text\n.globl _api,_api_new,_hidden\n_api:ret\n'
                          '_api_new:ret\n_hidden:ret\n.subsections_via_symbols\n')
            image = self.link(arch, [padding, obj], flags, cache=True, output=output)
            self.assertIn('_api_new', image.symbols)
            self.assertNotIn('_hidden', image.symbols)
            self.assertIn('patch-link:', image.stderr)

    def test_missing_explicit_exports_are_diagnosed(self):
        for arch in ARCHES:
            main = self.main(arch)
            for reference in [False, True]:
                result = self.link(arch, [main], ['-exported_symbol', '_missing'],
                                   success=False, reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('_missing', result.stderr)
            self.link(arch, [main], ['-exported_symbol', '_optional*'])
            self.link(arch, [main], ['-exported_symbol', '_missing', '-undefined', 'dynamic_lookup'])
            common = self.cc(arch, 'common', '.comm _common,8,3\n')
            self.link(arch, [main, common], ['-exported_symbol', '_common'])
            image = self.link(arch, [main, common], ['-dead_strip', '-exported_symbol', '_common'])
            self.assertIn('_common', image.symbols)
            obj = self.cc(arch, 'edit-export', '.text\n.globl _api\n_api:ret\n')
            output = self.directory / f'required-{arch}.dylib'
            flags = ['--incremental', '-exported_symbol', '_api']
            padding = self.cc(arch, 'required-padding', '.text\n.globl _padding\n_padding:.space 65536\n')
            self.link(arch, [padding, obj], flags, cache=True, output=output)
            previous = output.read_bytes()
            obj = self.cc(arch, 'edit-export', '.text\n.globl _other\n_other:ret\n')
            result = self.link(arch, [padding, obj], flags, cache=True, output=output, success=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn('_api', result.stderr)
            # A staged failure may restore the previous valid output (Darwin
            # needs fresh inodes); in-place reuse may remove it instead.
            if output.exists():
                self.assertEqual(output.read_bytes(), previous, 'failed link published changed bytes')

    def test_flat_namespace_aliases_are_bound_by_alias_name(self):
        for arch in ARCHES:
            call = 'bl' if arch == 'arm64' else 'callq'
            obj = self.cc(arch, 'aliases', f'.text\n.globl _real,_main\n_real:ret\n'
                          f'_main:{call} _alias\nret\n.data\n.quad _alias\n')
            for reference in [False, True]:
                for filtering in [[], ['-exported_symbol', '_alias']]:
                    output = self.directory / f'aliases-{arch}-{reference}-{len(filtering)}'
                    self.link(arch, [obj], ['-flat_namespace', '-undefined', 'dynamic_lookup',
                              '-alias', '_middle', '_alias', '-alias', '_real', '_middle',
                              *filtering], reference=reference, output=output)
                    binds = self.run_tool(['llvm-objdump', '--macho', '--bind', '--lazy-bind', output])
                    self.assertRegex(binds.stdout, r'flat-namespace\s+_alias\b')

    def test_icf_keeps_absolute_symbols_got_slot_identity(self):
        for arch in ARCHES:
            objects = []
            for name, value in [('first', 42), ('second', 99)]:
                code = ('leaq local_abs@GOTPCREL(%rip),%rax\nretq\n' if arch == 'x86_64'
                        else 'adr x0,Lslot\nldrsw x1,[x0]\nadd x0,x0,x1\nret\n'
                             'Lslot:.long local_abs@GOT - .\n')
                objects.append(self.cc(arch, name, f'.text\n.globl _{name}\n_{name}:{code}'
                                       f'local_abs={value}\n.subsections_via_symbols\n'))
            for reference in [False, True]:
                image = self.link(arch, objects, ['--icf=all'], reference=reference)
                self.assertNotEqual(image.symbols['_first'], image.symbols['_second'])
                for name, value in [('first', 42), ('second', 99)]:
                    start = image.symbols['_' + name]
                    field, pc = (start + 3, start + 7) if arch == 'x86_64' else (start + 16, start + 16)
                    slot = pc + image.read(field, '<i')
                    self.assertEqual(image.read(slot, '<Q'), value)

    def test_unterminated_cstring_sections_are_rejected(self):
        for arch in ARCHES:
            main = self.main(arch)
            bad = self.cc(arch, 'bad-string', '.section __TEXT,__cstring,cstring_literals\n'
                          '.ascii "unterminated"\n')
            for reference in [False, True]:
                result = self.link(arch, [main, bad], success=False, reference=reference)
                self.assertNotEqual(result.returncode, 0)
                self.assertRegex(result.stderr, 'null terminated')
            good = self.cc(arch, 'good-string', '.section __TEXT,__cstring,cstring_literals\n'
                           '.asciz "terminated"\n')
            self.link(arch, [main, good])

    def test_conflicting_section_types_cannot_discard_initialized_data(self):
        for arch in ARCHES:
            main = self.main(arch)
            zero = self.cc(arch, 'zero', '.zerofill __DATA,__mixed,_zero,8,3\n')
            data = self.cc(arch, 'data', '.section __DATA,__mixed,regular\n'
                           '.globl _value\n_value:.quad 123\n')
            for objects in [[zero, data], [data, zero]]:
                result = self.link(arch, [main, *objects], success=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('conflicting section types', result.stderr)


if __name__ == '__main__':
    unittest.main()
