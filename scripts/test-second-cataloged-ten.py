#!/usr/bin/env -S uv run --managed-python --script
"""Second cataloged repair batch, compared with GNU ld and pinned LLD."""
import os
from pathlib import Path
import platform
import re
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
GNU = os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')
REFS = {name: reference_lld(name) for name in ['ld.lld', 'lld-link', 'ld64.lld']}


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux with cross-target LLVM tools')
class CatalogedTen(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-second-ten-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ['bald', *REFS]:
            (self.root / name).symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
        self.obj('entry', '.text\n.globl _start\n_start: ret\n'
                 '.section .note.GNU-stack,"",@progbits\n')

    def run_tool(self, args, success=True):
        if Path(args[0]).parent == self.root:
            args = [args[0], '--no-fork', *args[1:]]
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, f'{args}:\n{result.stderr}')
        return result

    def obj(self, name, source, target='x86_64-linux-gnu'):
        (self.root / f'{name}.s').write_text(source)
        self.run_tool(['clang', f'--target={target}', '-c', f'{name}.s', '-o', f'{name}.o'])
        return f'{name}.o'

    def elf_linkers(self):
        return [(GNU, self.root / 'bald'), (REFS['ld.lld'], self.root / 'ld.lld')]

    def read(self, *args):
        return self.run_tool(['readelf', *args, 'out']).stdout

    def symbols(self):
        return {m[2]: int(m[1], 16) for m in
                re.finditer(r'(?m)^\s*\d+:\s+([0-9a-f]+)\s+\d+\s+\S+\s+\S+\s+\S+\s+\S+\s+(\S+)\s*$',
                            self.read('-sW'))}

    def test_A6_4_orphans_keep_first_occurrence(self):
        obj = self.obj('orphans', '.section zzz,"a",@progbits\n.globl zsym\nzsym: .byte 1\n'
                       '.section aaa,"a",@progbits\n.globl asym\nasym: .byte 2\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for pair in self.elf_linkers():
            for linker in pair:
                self.run_tool([linker, '-o', 'out', 'entry.o', obj])
                values = self.symbols()
                self.assertLess(values['zsym'], values['asym'])

    def test_A7_3_self_insert_is_diagnosed(self):
        obj = self.obj('orphans', '.section aaa,"a",@progbits\n.byte 1\n'
                       '.section zzz,"a",@progbits\n.byte 2\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for direction in ['AFTER', 'BEFORE']:
            (self.root / 'script').write_text('SECTIONS { .aaa : { *(aaa) } '
                                            '.zzz : { *(zzz) } } INSERT ' + direction + ' .zzz;')
            for pair in self.elf_linkers():
                for linker in pair:
                    result = self.run_tool([linker, '-o', 'out', 'entry.o', obj,
                                            '-T', 'script'], success=False)
                    self.assertEqual(result.returncode, 1, result.stderr)
                    self.assertNotIn('panicked', result.stderr)
                    self.assertIn('.zzz', result.stderr)

    def test_A7_3_self_insert_prefixes_are_not_default_anchors(self):
        for name in ['.text.extra', '.note.custom', '.rela.custom', '.gnu.version_custom',
                     '.debug_extra', '.toc', '.sdata']:
            # A same-named orphan input does not provide another output description.
            obj = self.obj('anchor', f'.section {name},"a",@progbits\n.byte 1\n')
            for direction in ['BEFORE', 'AFTER']:
                (self.root / 'script').write_text(
                    f'SECTIONS {{ {name} : {{ *({name}) }} }} INSERT {direction} {name};')
                for pair in self.elf_linkers():
                    for linker in pair:
                        result = self.run_tool([linker, '-o', 'out', 'entry.o', obj,
                                                '-T', 'script'], success=False)
                        self.assertNotEqual(result.returncode, 0, (name, direction, linker))
                        self.assertIn(name, result.stderr)
                        self.assertNotIn('panicked', result.stderr)

    def test_A7_3_empty_self_insert_is_diagnosed(self):
        for direction in ['BEFORE', 'AFTER']:
            (self.root / 'script').write_text(
                f'SECTIONS {{ .missing : {{ }} }} INSERT {direction} .missing;')
            for pair in self.elf_linkers():
                for linker in pair:
                    result = self.run_tool([linker, '-o', 'out', 'entry.o',
                                            '-T', 'script'], success=False)
                    self.assertNotEqual(result.returncode, 0, (direction, linker))
                    self.assertIn('.missing', result.stderr)
                    self.assertNotIn('panicked', result.stderr)

    def test_A7_3_default_self_insert_anchors_are_kept(self):
        # GNU retains virtual default anchors; LLD requires an external anchor.
        for name in ['.text', '.data', '.rodata', '.comment', '.debug_info', '.init_array']:
            for direction in ['BEFORE', 'AFTER']:
                (self.root / 'script').write_text(
                    f'SECTIONS {{ .first : {{ BYTE(1) }} {name} : {{ *({name}) BYTE(2) }} '
                    f'.last : {{ BYTE(3) }} }} INSERT {direction} {name};')
                expected = None
                for linker in [GNU, self.root / 'bald']:
                    self.run_tool([linker, '-o', 'out', 'entry.o', '-T', 'script'])
                    headers = self.read('-SW')
                    names = [line.split(']')[1].split()[0] for line in headers.splitlines()
                             if ']' in line and line.split(']')[1].split()
                             and line.split(']')[1].split()[0] in ['.first', name, '.last']]
                    if expected is None:
                        expected = names
                    self.assertEqual(names, expected, (name, direction, linker))
                for linker in [REFS['ld.lld'], self.root / 'ld.lld']:
                    result = self.run_tool([linker, '-o', 'out', 'entry.o', '-T', 'script'], success=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn(name, result.stderr)
                    self.assertNotIn('panicked', result.stderr)

    def test_A7_3_custom_anchor_from_another_insert_group(self):
        for direction in ['BEFORE', 'AFTER']:
            (self.root / 'script').write_text(
                'SECTIONS { .anchor : { BYTE(1) } } INSERT AFTER .text; '
                f'SECTIONS {{ .moved : {{ BYTE(2) }} }} INSERT {direction} .anchor;')
            expected = None
            for pair in self.elf_linkers():
                for linker in pair:
                    self.run_tool([linker, '-o', 'out', 'entry.o', '-T', 'script'])
                    headers = self.read('-SW')
                    names = [line.split(']')[1].split()[0] for line in headers.splitlines()
                             if ']' in line and line.split(']')[1].split()
                             and line.split(']')[1].split()[0] in ['.text', '.anchor', '.moved']]
                    if expected is None:
                        expected = names
                    self.assertEqual(names, expected, (direction, linker))

    def test_A6_4_ppc64_toc_stays_next_to_got(self):
        obj = self.obj('toc', '.text\n.globl _start\n.type _start,@function\n_start: blr\n'
                       '.data\n.quad .TOC.\n.section .toc,"aw",@progbits\n.quad _start\n',
                       'powerpc64le-linux-gnu')
        for linker in [REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', obj])
            names = re.findall(r'(?m)^\s*\[\s*\d+\]\s+(\S+)\s+PROGBITS', self.read('-SW'))
            self.assertEqual(names[names.index('.got') + 1], '.toc', names)

    def test_A16_5_existing_cross_output_filter(self):
        obj = self.obj('graph', '.section .text.b,"ax",@progbits\n.globl b\nb: ret\n'
                       '.section .text.a,"ax",@progbits\n.globl a\na: ret\n'
                       '.section other,"ax",@progbits\n.globl other_fn\nother_fn: ret\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        (self.root / 'graph.txt').write_text('a other_fn 10000\n')
        for linker in [REFS['ld.lld'], self.root / 'ld.lld']:
            for algorithm in ['hfsort', 'cdsort']:
                self.run_tool([linker, '-o', 'out', 'entry.o', obj,
                               '--call-graph-ordering-file=graph.txt',
                               '--call-graph-profile-sort=' + algorithm])
                values = self.symbols()
                self.assertLess(values['b'], values['a'])

    def test_A10_4_macho_alignment_uses_output_names(self):
        obj = self.obj('mac', '.text\n.globl _main\n_main: ret\n'
                       '.section __DATA,__const\n.quad 7\n', 'x86_64-apple-macos')
        for options, segment, section in [([], '__DATA_CONST', '__const'),
                (['-rename_section', '__DATA', '__const', '__RENAMED', '__value'],
                 '__RENAMED', '__value')]:
            for linker in [REFS['ld64.lld'], self.root / 'ld64.lld']:
                self.run_tool([linker, '-arch', 'x86_64', '-platform_version', 'macos', '13.0',
                               '13.0', '-dylib', '-data_const', *options,
                               '-sectalign', segment, section, '0x4000', '-o', 'out', obj])
                headers = self.run_tool(['llvm-readobj', '--sections', 'out']).stdout
                record = next(s for s in headers.split('Section {') if f'Name: {section} ' in s)
                self.assertIn(f'Segment: {segment} ', record)
                self.assertIn('Alignment: 14\n', record)
                address = int(re.search(r'Address: (0x[0-9A-F]+)', record)[1], 16)
                self.assertEqual(address % 0x4000, 0)

    def test_X7_2_mingw_dotted_names(self):
        obj = self.obj('win', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n'
                       '.section .foo.bar,"dr"\n.byte 7\n.section .foo.baz,"dr"\n.byte 8\n'
                       '.section nodot.ext,"dr"\n.byte 9\n', 'x86_64-windows-msvc')
        for mingw, flavor, flags in [
                (True, 'lld-link', ['/lldmingw', '/entry:mainCRTStartup', '/subsystem:console', '/out:out']),
                (False, 'lld-link', ['/entry:mainCRTStartup', '/subsystem:console', '/out:out']),
                (True, 'ld.lld', ['-m', 'i386pep', '-e', 'mainCRTStartup', '--subsystem=console', '-o', 'out'])]:
            for linker in [REFS[flavor], self.root / flavor]:
                self.run_tool([linker, *flags, obj])
                data = (self.root / 'out').read_bytes()
                pe = struct.unpack_from('<I', data, 60)[0]
                count, optional = struct.unpack_from('<H', data, pe + 6)[0], struct.unpack_from('<H', data, pe + 20)[0]
                headers = [data[pe + 24 + optional + i * 40:pe + 24 + optional + (i + 1) * 40]
                           for i in range(count)]
                names = [h[:8].split(b'\0')[0] for h in headers]
                if mingw:
                    self.assertEqual(names.count(b'.foo'), 1, names)
                    self.assertIn(b'nodot', names)
                    foo = headers[names.index(b'.foo')]
                    offset = struct.unpack_from('<I', foo, 20)[0]
                    self.assertEqual(data[offset:offset + 2], b'\x07\x08')
                else:
                    self.assertIn(b'.foo.bar', names)
                    self.assertIn(b'.foo.baz', names)

    def test_X8_19_gnu_map_directory(self):
        (self.root / 'maps').mkdir()
        (self.root / 'bin').mkdir()
        for directory in ['maps', 'maps/']:
            for linker in [GNU, self.root / 'bald']:
                self.run_tool([linker, '-o', 'bin/result', 'entry.o', '-Map=' + directory])
                path = self.root / 'maps/result.map'
                self.assertIn('_start', path.read_text())
                path.unlink()
        (self.root / 'map-script').write_text('OUTPUT(bin/from_script)\n'
                                             'SECTIONS { . = 0x400000; .text : { *(.text) } }\n')
        for linker in [GNU, self.root / 'bald']:
            self.run_tool([linker, 'entry.o', '-T', 'map-script', '-Map=maps/'])
            path = self.root / 'maps/from_script.map'
            self.assertIn('_start', path.read_text())
            path.unlink()
        for linker in [REFS['ld.lld'], self.root / 'ld.lld']:
            result = self.run_tool([linker, '-o', 'out', 'entry.o', '-Map=maps/'], success=False)
            self.assertEqual(result.returncode, 1)
        # GNU ld 2.42 diagnoses this error but returns success. Keep Bald's
        # nonzero status requirement independent of that reference quirk.
        result = self.run_tool([GNU, '-o', 'out', 'entry.o', '-Map=missing/'], success=False)
        self.assertIn('cannot open map file', result.stderr)
        self.assertFalse((self.root / 'missing').exists())
        result = self.run_tool([self.root / 'bald', '-o', 'out', 'entry.o', '-Map=missing/'],
                               success=False)
        self.assertEqual(result.returncode, 1)
        self.assertFalse((self.root / 'missing').exists())

    def test_X2_3_rv32_64bit_field(self):
        obj = self.obj('rv', '.text\n.globl _start\n_start: ret\n'
                       '.data\n.dword _start+7\n.dword 0x1122334455667788\n', 'riscv32-linux-gnu')
        for linker in [REFS['ld.lld'], self.root / 'ld.lld']:
            self.run_tool([linker, '-o', 'out', obj])
            address = self.symbols()['_start'] + 7
            # objcopy extracts the full eight-byte field and its neighbour.
            self.run_tool(['llvm-objcopy', '--dump-section=.data=data.bin', 'out'])
            self.assertEqual(struct.unpack('<QQ', (self.root / 'data.bin').read_bytes()),
                             (address, 0x1122334455667788))
            for option in ['-pie', '-shared']:
                result = self.run_tool([linker, '-o', 'out', obj, option], success=False)
                self.assertEqual(result.returncode, 1)
                self.assertIn('R_RISCV_64', result.stderr)

    def test_X13_3_static_dynamic_symbol(self):
        obj = self.obj('dynamic', '.data\n.hidden _DYNAMIC\n.quad _DYNAMIC\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for pair in self.elf_linkers():
            for linker in pair:
                result = self.run_tool([linker, '-o', 'out', 'entry.o', obj], success=False)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertIn('_DYNAMIC', result.stderr)
                for option in ['-pie', '-shared']:
                    self.run_tool([linker, '-o', 'out', 'entry.o', obj, option])
                    self.assertIn('_DYNAMIC', self.symbols())

    def test_X14_4_extraction_reports(self):
        entry = self.obj('archive_entry', '.text\n.globl special_entry\nspecial_entry: ret\n'
                         '.section .note.GNU-stack,"",@progbits\n')
        unused = self.obj('unused', '.data\n.globl unused\nunused: .quad 5\n'
                          '.section .note.GNU-stack,"",@progbits\n')
        self.run_tool(['ar', 'rcs', 'libentry.a', entry])
        self.run_tool(['ar', 'rcs', 'libunused.a', unused])
        for linker in [REFS['ld.lld'], self.root / 'ld.lld']:
            for options, reason in [([], '--entry'), (['-u', 'special_entry'], '<internal>')]:
                result = self.run_tool([linker, '-e', 'special_entry', '-o', 'out', 'libentry.a',
                                        'libunused.a', '--trace', '--why-extract=why', *options])
                self.assertEqual(result.stdout.splitlines(), ['libentry.a(archive_entry.o)'])
                self.assertEqual((self.root / 'why').read_text().splitlines(),
                                 ['reference\textracted\tsymbol',
                                  f'{reason}\tlibentry.a(archive_entry.o)\tspecial_entry'])
        result = self.run_tool([GNU, '-e', 'special_entry', '-o', 'out', 'libentry.a',
                                'libunused.a', '--trace'])
        expected = result.stdout.splitlines()
        result = self.run_tool([self.root / 'bald', '-e', 'special_entry', '-o', 'out',
                                'libentry.a', 'libunused.a', '--trace'])
        self.assertEqual(result.stdout.splitlines(), expected)

    def test_X19_6_gnu_symbolic_tag(self):
        for pair, gnu in zip(self.elf_linkers(), [True, False]):
            for linker in pair:
                for legacy in [False, True]:
                    for now in [False, True]:
                        self.run_tool([linker, '-shared', '-Bsymbolic', '-o', 'out', 'entry.o',
                                       '--disable-new-dtags' if legacy else '--enable-new-dtags',
                                       *(['-z', 'now'] if now else [])])
                        dynamic = self.read('-dW')
                        self.assertEqual('(SYMBOLIC)' in dynamic, gnu, dynamic)
                        flags = re.search(r'\(FLAGS\)\s+([^\n]+)', dynamic)
                        self.assertEqual(bool(flags and 'SYMBOLIC' in flags[1]), not (gnu and legacy))
                        self.assertEqual('(BIND_NOW)' in dynamic, gnu and legacy and now)

    def test_X21_1_lld_leaves_etext_undefined(self):
        obj = self.obj('etext', '.data\n.quad __etext\n'
                       '.section .note.GNU-stack,"",@progbits\n')
        for linker in [GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', 'entry.o', obj])
            self.assertIn('__etext', self.symbols())
        for linker in [REFS['ld.lld'], self.root / 'ld.lld']:
            result = self.run_tool([linker, '-o', 'out', 'entry.o', obj], success=False)
            self.assertEqual(result.returncode, 1, result.stderr)
            self.assertIn('__etext', result.stderr)
            self.run_tool([linker, '-o', 'out', 'entry.o', obj, '--defsym=__etext=123'])
            self.assertEqual(self.symbols()['__etext'], 123)


if __name__ == '__main__':
    unittest.main()
