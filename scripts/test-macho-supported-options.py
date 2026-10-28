#!/usr/bin/env python3
"""Actual Mach-O CPU selection, LTO artifacts and initializer offsets.

Usage: test-macho-supported-options.py BALD [unittest options]. No Apple SDK
is needed for the decoder checks; Apple runtime execution is separate.
"""
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = str(Path(sys.argv.pop(1)).resolve())
REFERENCE = reference_lld('ld64.lld')


class Image:
    def __init__(self, path):
        self.data = path.read_bytes()
        self.sections = {}
        self.symbols = {}
        self.commands = []
        self.base = None
        at = 32
        for _ in range(struct.unpack_from('<I', self.data, 16)[0]):
            command, size = struct.unpack_from('<II', self.data, at)
            self.commands.append(command)
            if command == 0x19:
                segment = self.data[at + 8:at + 24].rstrip(b'\0').decode()
                if segment == '__TEXT':
                    self.base = struct.unpack_from('<Q', self.data, at + 24)[0]
                for i in range(struct.unpack_from('<I', self.data, at + 64)[0]):
                    s = at + 72 + i * 80
                    name = self.data[s:s + 16].rstrip(b'\0').decode()
                    seg = self.data[s + 16:s + 32].rstrip(b'\0').decode()
                    address, length, offset, alignment = struct.unpack_from('<QQII', self.data, s + 32)
                    flags = struct.unpack_from('<I', self.data, s + 64)[0]
                    self.sections[seg, name] = (address, length, offset, alignment, flags)
            elif command == 2:
                symoff, count, stroff, _ = struct.unpack_from('<IIII', self.data, at + 8)
                for i in range(count):
                    name, kind, _, _, address = struct.unpack_from('<IBBHQ', self.data, symoff + i * 16)
                    if not kind & 0xe0 and kind & 0x0e:
                        end = self.data.index(0, stroff + name)
                        self.symbols[self.data[stroff + name:end].decode()] = address
            at += size

    def initializer_addresses(self):
        _, size, offset, alignment, flags = self.sections['__TEXT', '__init_offsets']
        assert alignment == 2 and flags & 0xff == 0x16
        return [self.base + struct.unpack_from('<I', self.data, offset + i)[0]
                for i in range(0, size, 4)]


class SupportedOptions(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-macho-supported-')
        self.addCleanup(tmp.cleanup)
        self.dir = Path(tmp.name)
        self.env = dict(os.environ, BALD_CACHE='0')
        self.serial = 0
        self.alias = self.dir / 'ld64.lld'
        self.alias.symlink_to(BINARY)

    def run_tool(self, args, success=True, cache=False):
        result = subprocess.run(list(map(str, args)), cwd=self.dir,
                                env=dict(self.env, BALD_CACHE=str(self.dir / 'cache')) if cache else self.env,
                                capture_output=True, text=True, timeout=120)
        if success:
            self.assertEqual(result.returncode, 0, f'{args}: {result.stderr}')
        return result

    def compile(self, arch, name, source, flags=()):
        path = self.dir / name
        path.write_text(source)
        output = path.with_suffix('.o')
        self.run_tool(['clang', '-target', arch + '-apple-macos13', '-c', *flags, path, '-o', output])
        return output

    def link(self, arch, objects, flags=(), reference=False, output=None, cache=False, success=True):
        self.serial += 1
        output = output or self.dir / f'out-{self.serial}.dylib'
        command = [REFERENCE] if reference else [self.alias, '--no-fork', '--threads=1']
        result = self.run_tool([*command, '-arch', arch, '-platform_version', 'macos', '13', '13',
                                '-dylib', *flags, *objects, '-o', output], success, cache)
        return output if success else result

    def test_cpu_selection_changes_real_full_and_thin_lto_codegen(self):
        source = '''target datalayout = "e-m:o-p270:32:32-p271:32:32-p272:64:64-i64:64-i128:128-f80:128-n8:16:32:64-S128"
target triple = "x86_64-apple-macosx13.0.0"
define <8 x i32> @add8(<8 x i32> %a, <8 x i32> %b) {
 %c = add <8 x i32> %a, %b
 ret <8 x i32> %c
}
'''
        (self.dir / 'vector.ll').write_text(source)
        self.run_tool(['llvm-as', 'vector.ll', '-o', 'full.bc'])
        self.run_tool(['opt', '-module-summary', 'full.bc', '-o', 'thin.bc'])
        for mode in ['full', 'thin']:
            for reference in [True, False]:
                for flags, avx in [((), False), (('-mcpu', 'haswell'), True),
                                   (('-mcpu', 'haswell', '-mcpu', 'x86-64'), False)]:
                    output = self.link('x86_64', [mode + '.bc'], flags, reference)
                    code = self.run_tool(['llvm-objdump', '--disassemble', output]).stdout
                    self.assertEqual('vpaddd' in code, avx, code)
                    self.assertIn('ret', code)

    def test_full_and_thin_temps_reappear_after_cache_hits(self):
        for mode in ['full', 'thin']:
            objects = [self.compile('x86_64', f'{mode}-{i}.c', f'int f{i}(int x){{return x+{i};}}',
                                    ['-flto=' + mode, '-O2']) for i in range(2)]
            for reference in [True, False]:
                output = self.dir / f'temps-{mode}-{reference}.dylib'
                flags = ['-save-temps', '-cache_path_lto', str(self.dir / 'lto-cache')]
                self.link('x86_64', objects, flags, reference, output, cache=True)
                expected = ([Path(str(output) + '.lto.o'), Path(str(output) + '.0.4.opt.bc')]
                            if mode == 'full' else [Path(str(output) + '1.lto.o'),
                             Path(str(output) + '2.lto.o'), Path(str(output) + '.index.bc'),
                             *[Path(str(obj) + '.4.opt.bc') for obj in objects]])
                expected.append(Path(str(output) + '.resolution.txt'))
                for path in expected:
                    self.assertTrue(path.exists(), path)
                    self.assertGreater(path.stat().st_size, 0, path)
                    path.unlink()
                self.link('x86_64', objects, flags, reference, output, cache=True)
                for path in expected:
                    # LLD's native ThinLTO cache skips backend stage hooks.
                    # Bald intentionally regenerates every requested stage.
                    if reference and mode == 'thin' and path.name.endswith('.o.4.opt.bc'):
                        continue
                    self.assertTrue(path.exists(), path)
                    if path.suffix == '.bc':
                        self.run_tool(['llvm-bcanalyzer', '--dump', path])
                    elif path.name.endswith('.lto.o'):
                        self.run_tool(['llvm-readobj', '--file-headers', path])

    def test_initializer_offsets_preserve_order_gc_and_fixups(self):
        for arch in ['x86_64', 'arm64']:
            source = '''.text
.globl _entry, _first, _second
.private_extern _first, _second
_entry: ret
_first: ret
_second: ret
_unused: ret
.section __DATA,__mod_init_func,mod_init_funcs
.quad _second, _first
.subsections_via_symbols
'''
            obj = self.compile(arch, f'ctors-{arch}.s', source)
            for reference in [True, False]:
                for gc in [[], ['-dead_strip']]:
                    for chains in ['-fixup_chains', '-no_fixup_chains']:
                        output = self.link(arch, [obj], ['-init_offsets', *gc, chains], reference)
                        image = Image(output)
                        self.assertEqual(image.initializer_addresses(),
                                         [image.symbols['_second'], image.symbols['_first']])
                        self.assertFalse(any(name == '__mod_init_func' for _, name in image.sections))
                        if gc:
                            self.assertNotIn('_unused', image.symbols)
                        dump = self.run_tool(['llvm-objdump', '--macho', '--rebase', output]).stdout
                        self.assertNotIn('__init_offsets', dump)

    def test_imported_initializer_uses_a_stub(self):
        for arch in ['x86_64', 'arm64']:
            provider = self.compile(arch, f'provider-{arch}.s', '.text\n.globl _init\n_init: ret\n')
            dylib = self.link(arch, [provider], ['-install_name', '@rpath/provider.dylib'], True)
            obj = self.compile(arch, f'import-{arch}.s',
                               '.section __DATA,__mod_init_func,mod_init_funcs\n.quad _init\n')
            for reference in [True, False]:
                image = Image(self.link(arch, [obj, dylib], ['-init_offsets'], reference))
                start, size, *_ = image.sections['__TEXT', '__stubs']
                self.assertEqual(image.initializer_addresses(), [start])
                self.assertGreater(size, 0)

    def test_dead_table_references_are_removed_before_validation(self):
        for arch in ['x86_64', 'arm64']:
            obj = self.compile(arch, f'dead-ref-{arch}.s',
                '.text\n.globl _entry, _first, _dead\n.private_extern _first, _dead\n'
                '_entry: ret\n_first: ret\n_dead: .quad _arr\n'
                '.section __DATA,__mod_init_func,mod_init_funcs\n.globl _arr\n_arr: .quad _first\n'
                '.subsections_via_symbols\n')
            for reference in [True, False]:
                image = Image(self.link(arch, [obj], ['-init_offsets', '-dead_strip'], reference))
                self.assertEqual(image.initializer_addresses(), [image.symbols['_first']])
                self.assertNotIn('_dead', image.symbols)
                self.assertNotIn('_arr', image.symbols)

    def test_incremental_links_and_explicit_init_keep_valid_offsets(self):
        for arch in ['x86_64', 'arm64']:
            obj = self.compile(arch, f'incremental-{arch}.s',
                '.text\n.globl _before, _first\n_before: ret\n_first: ret\n'
                '.section __DATA,__mod_init_func,mod_init_funcs\n.quad _first\n')
            output = self.dir / f'incremental-{arch}.dylib'
            flags = ['-init_offsets', '-init', '_before', '--incremental', '--stats']
            for _ in range(2):
                image = Image(self.link(arch, [obj], flags, output=output, cache=True))
                self.assertEqual(image.initializer_addresses(), [image.symbols['_first']])
                self.assertEqual(image.sections['__TEXT', '__init_offsets'][1], 4)
                self.assertIn(0x1a, image.commands)  # Existing LC_ROUTINES_64 semantics.

    def test_initializer_overflow_is_diagnosed(self):
        for arch in ['x86_64', 'arm64']:
            obj = self.compile(arch, f'overflow-{arch}.s',
                '.section __FAR,__code,regular,pure_instructions\n.globl _far\n_far: ret\n'
                '.zerofill __DATA,__bss,_huge,0x100000000,0\n'
                '.section __DATA,__mod_init_func,mod_init_funcs\n.quad _far\n')
            for reference in [True, False]:
                result = self.link(arch, [obj], ['-init_offsets'], reference, success=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('32 bits', result.stderr)

    def test_initializer_conversion_validates_addends_and_references(self):
        for arch in ['x86_64', 'arm64']:
            for text, message in [
                ('.text\n.globl _f\n_f: ret\n.section __DATA,__mod_init_func,mod_init_funcs\n.quad _f+1\n', 'addend'),
                ('.text\n_f: ret\n.section __DATA,__mod_init_func,mod_init_funcs\n.globl _arr\n_arr: .quad _f\n.data\n.quad _arr\n', 'cannot reference'),
            ]:
                obj = self.compile(arch, 'invalid.s', text)
                for reference in [True, False]:
                    result = self.link(arch, [obj], ['-init_offsets'], reference, success=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(message, result.stderr)


if __name__ == '__main__':
    unittest.main()
