#!/usr/bin/env -S uv run --managed-python --script
"""X8 command-line regressions, checked against GNU ld and pinned LLD."""
import os
from pathlib import Path
import platform
import re
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest

from reference_lld import reference_lld
from script_support import require_gnu_ld

BINARY = Path(sys.argv.pop(1)).resolve()
LLD = reference_lld('ld.lld')
LLD_LINK = reference_lld('lld-link')
GNU = os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64',
                     'requires x86-64 Linux and a GNU ELF reference linker')
class CatalogedOptions(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-x8-options-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ['bald', 'ld.lld', 'lld-link']:
            (self.root / name).symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
        self.obj('entry', '.text\n.globl _start\n_start: ret\n'
                 '.data\n.globl datum\ndatum: .quad 1\n'
                 '.section .note.GNU-stack,"",@progbits\n')

    def run_tool(self, args, success=True):
        if str(args[0]) == GNU:
            require_gnu_ld(self, GNU)
        if args[0] == 'readelf' and not shutil.which('readelf'):
            args = [shutil.which('greadelf') or 'llvm-readelf', *args[1:]]
        if Path(args[0]).parent == self.root and Path(args[0]).name in ['bald', 'ld.lld', 'lld-link']:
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
        return [(GNU, self.root / 'bald'), (LLD, self.root / 'ld.lld')]

    def read(self, *args):
        return self.run_tool(['readelf', *args, 'out']).stdout

    def test_X8_4_pe_optional_values_reset(self):
        obj = self.obj('win', '.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n',
                       'x86_64-windows-msvc')
        options = ['/stack:0x200000,0x2000', '/stack:0x300000',
                   '/heap:0x400000,0x3000', '/heap:0x500000',
                   '/subsystem:console,10.2', '/subsystem:windows']
        for linker in [LLD_LINK, self.root / 'lld-link']:
            self.run_tool([linker, '/entry:mainCRTStartup', '/out:out', obj, *options])
            data = (self.root / 'out').read_bytes()
            optional = struct.unpack_from('<I', data, 60)[0] + 24
            self.assertEqual(struct.unpack_from('<HH', data, optional + 48), (6, 0))
            self.assertEqual(struct.unpack_from('<QQQQ', data, optional + 72),
                             (0x300000, 0x1000, 0x500000, 0x1000))

    def test_X8_6_last_section_address(self):
        for linkers, text in zip(self.elf_linkers(), [0x600000, 0x500000]):
            for linker in linkers:
                self.run_tool([linker, '-o', 'out', 'entry.o',
                               '-Ttext=0x500000', '--section-start', '.text=0x600000',
                               '--section-start=.data=0x700000', '-Tdata', '0x800000'])
                symbols = self.read('-sW')
                for name, address in [('_start', text), ('datum', 0x800000)]:
                    self.assertRegex(symbols, rf'(?m)\b{address:016x}\b.*\b{name}$')
                for options in [['-Ttext=0x500000', '-Ttext', '0x600000'],
                                ['--section-start=.text=0x500000',
                                 '--section-start=.text=0x600000']]:
                    self.run_tool([linker, '-o', 'out', 'entry.o', *options])
                    self.assertRegex(self.read('-sW'), r'(?m)\b0000000000600000\b.*\b_start$')

    def test_X8_7_last_undefined_policy(self):
        self.obj('missing', '.data\n.quad missing_symbol\n')
        ignore = ['--unresolved-symbols=ignore-all']
        for linkers in self.elf_linkers():
            for linker in linkers:
                for strict in [['--no-undefined'], ['-z', 'defs'], ['-zdefs']]:
                    for options, ok in [(ignore + strict, False), (strict + ignore, True)]:
                        with self.subTest(linker=str(linker), options=options):
                            result = self.run_tool([linker, '-shared', '-o', 'out',
                                                    'missing.o', *options], success=False)
                            self.assertEqual(result.returncode == 0, ok, result.stderr)
                            if not ok:
                                self.assertIn('missing_symbol', result.stderr)

    def test_X8_9_filter_replacement_and_accumulation(self):
        options = ['--filter=first.so', '--filter', 'second.so', '-F', 'third.so', '--filter=last.so']
        for linkers, expected in zip(self.elf_linkers(),
                                    [['last.so'], ['first.so', 'second.so', 'third.so', 'last.so']]):
            for linker in linkers:
                self.run_tool([linker, '-shared', '-o', 'out', 'entry.o', *options])
                names = re.findall(r'\(FILTER\).*\[(.*?)\]', self.read('-dW'))
                self.assertEqual(names, expected)

    def test_X8_11_r_with_existing_file(self):
        self.obj('absolute', '.globl absolute\n.set absolute,123\n')
        for linkers, expected in zip(self.elf_linkers(), [[], ['absolute.o']]):
            for linker in linkers:
                for options in [['-R', 'absolute.o'], ['-Rabsolute.o']]:
                    self.run_tool([linker, '-shared', '-o', 'out', 'entry.o', *options])
                    paths = re.findall(r'\((?:RUNPATH|RPATH)\).*\[(.*?)\]', self.read('-dW'))
                    self.assertEqual(paths, expected)

    def test_X8_10_pinned_reference_build_id_is_sha1(self):
        for linkers in self.elf_linkers():
            for linker in linkers:
                self.run_tool([linker, '-o', 'out', 'entry.o', '--build-id'])
                build_id = re.search(r'Build ID: ([0-9a-f]+)', self.read('-nW'))[1]
                self.assertEqual(len(build_id), 40)

    def test_X8_13_lld_explicit_export_beats_exclusion(self):
        obj = self.obj('export', '.text\n.globl exported\nexported: ret\n',
                       'x86_64-windows-gnu')
        for linker in [LLD, self.root / 'ld.lld']:
            for options, expected in [(['--exclude-all-symbols', '--export-all-symbols'], True),
                                      (['--export-all-symbols', '--exclude-all-symbols'], True)]:
                self.run_tool([linker, '-m', 'i386pep', '-shared', '-e', 'exported',
                               '-o', 'out', obj, *options])
                exports = self.run_tool(['llvm-readobj', '--coff-exports', 'out']).stdout
                self.assertEqual('Name: exported' in exports, expected)

    def test_X8_12_missing_versioned_symbol(self):
        (self.root / 'versions').write_text('V1 { global: absent_symbol; };\n')
        for linkers, default_ok in zip(self.elf_linkers(), [True, False]):
            for linker in linkers:
                for flags, ok in [([], default_ok), (['--undefined-version'], True),
                                   (['--no-undefined-version'], False)]:
                    result = self.run_tool([linker, '-shared', '-o', 'out', 'entry.o',
                                            '--version-script=versions', *flags], success=False)
                    self.assertEqual(result.returncode == 0, ok, result.stderr)
                    if not ok:
                        self.assertIn('absent_symbol', result.stderr)

    def test_X8_14_y_search_path(self):
        self.obj('request', '.data\n.quad from_library\n')
        self.obj('library', '.data\n.globl from_library\nfrom_library: .quad 7\n')
        (self.root / 'libraries').mkdir()
        self.run_tool(['ar', 'rcs', 'libraries/libfound.a', 'library.o'])
        for linker in [GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', 'entry.o', 'request.o',
                           '-Y', 'nonexistent:libraries', '-lfound'])
            self.assertIn('from_library', self.read('-sW'))
        self.obj('explicit', '.data\n.globl from_library\nfrom_library: .quad 9\n')
        (self.root / 'explicit').mkdir()
        self.run_tool(['ar', 'rcs', 'explicit/libfound.a', 'explicit.o'])
        for linker in [GNU, self.root / 'bald']:
            self.run_tool([linker, '-o', 'out', 'entry.o', 'request.o',
                           '-Y', 'nonexistent', '-Y', 'P,libraries', '-Lexplicit', '-lfound'])
            self.assertIn('09000000', self.read('-x', '.data'))

    def test_X8_16_joined_auxiliary(self):
        for linker in [GNU, self.root / 'bald']:
            self.run_tool([linker, '-shared', '-o', 'out', 'entry.o',
                           '-ffirst.so', '--auxiliary=second.so', '-f', 'third.so'])
            names = re.findall(r'\(AUXILIARY\).*\[(.*?)\]', self.read('-dW'))
            self.assertEqual(names, ['first.so', 'second.so', 'third.so'])


    def test_X19_2_lld_warning_defaults(self):
        self.obj('rwx', '.section .rwx,"awx",@progbits\n.byte 0\n'
                 '.section .note.GNU-stack,"",@progbits\n')
        for linker in [LLD, self.root / 'ld.lld']:
            result = self.run_tool([linker, '-o', 'out', 'entry.o', 'rwx.o', '--fatal-warnings'])
            self.assertNotIn('warning:', result.stderr)

    def test_X19_4_lld_shared_no_pie(self):
        for linker in [LLD, self.root / 'ld.lld']:
            for options in [['-shared', '-no-pie'], ['-no-pie', '-shared'],
                            ['-shared', '-pie', '-no-pie'], ['-pie', '-no-pie', '-shared']]:
                self.run_tool([linker, '-o', 'out', 'entry.o', *options])
                self.assertRegex(self.read('-hW'), r'Type:\s+DYN')
            for options in [['-shared', '-pie'], ['-pie', '-shared']]:
                result = self.run_tool([linker, '-o', 'out', 'entry.o', *options], success=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('-shared', result.stderr)
                self.assertIn('-pie', result.stderr)


if __name__ == '__main__':
    unittest.main()
