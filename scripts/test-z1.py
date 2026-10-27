#!/usr/bin/env python3
"""Z1 ELF driver regressions, compared with GNU ld 2.44 and pinned LLD 23."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64

from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
GNU = os.environ.get('BALD_REFERENCE_GNU_LD', 'ld')
LLD = reference_lld('ld.lld')
GNU_VERSION = tuple(map(int, re.search(r'(\d+)\.(\d+)', subprocess.check_output([GNU, '--version'], text=True)).groups()))



class Z1(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        directory = tempfile.TemporaryDirectory(prefix='bald-z1-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ['bald', 'ld.lld']:
            (self.root / name).symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')
        self.obj('entry', '.text\n.globl _start\n_start: ret\n')

    def run_tool(self, args, success=True):
        if Path(args[0]).parent == self.root:
            args = [args[0], '--no-fork', *args[1:]]
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=90)
        if success:
            self.assertEqual(result.returncode, 0, f'{args}:\n{result.stderr}')
        return result

    def obj(self, name, source, target='x86_64-linux-gnu'):
        (self.root / f'{name}.s').write_text(
            source + '\n.section .note.GNU-stack,"",@progbits\n')
        self.run_tool(['clang', f'--target={target}', '-c', f'{name}.s', '-o', f'{name}.o'])
        return f'{name}.o'

    def pair(self, lld=False):
        return [LLD, self.root / 'ld.lld'] if lld else [GNU, self.root / 'bald']

    def read(self, *args):
        return self.run_tool(['readelf', *args, 'out']).stdout

    def symbols(self, dynamic=False):
        text = self.read('--dyn-syms' if dynamic else '--syms', '-W')
        if not dynamic:
            text = text.split("Symbol table '.symtab'")[-1]
        return {m[6]: (int(m[1], 16), int(m[2]), m[3], m[4], m[5]) for m in
                re.finditer(r'(?m)^[ \t]*\d+:[ \t]+([0-9a-f]+)[ \t]+(\d+)[ \t]+(\S+)[ \t]+(\S+)[ \t]+\S+[ \t]+(\S+)[ \t]+(\S+)',
                            text)}

    def test_01_retain_does_not_hide_dynamic_exports(self):
        obj = self.obj('exports', '.data\n.globl keep,other\nkeep: .quad 1\nother: .quad 2\n')
        (self.root / 'retain').write_text('keep\n')
        for lld in [False, True]:
            for script in [[], ['--version-script=versions']]:
                (self.root / 'versions').write_text('V1 { global: keep; other; };')
                for linker in self.pair(lld):
                    self.run_tool([linker, '-shared', obj, '--retain-symbols-file=retain', *script, '-o', 'out'])
                    self.assertIn('other' + ('@@V1' if script else ''), self.symbols(True))
                    self.assertNotIn('other', self.symbols())
                    self.assertIn('keep', self.symbols())

    def test_02_static_is_positional(self):
        obj = self.obj('lib', '.data\n.globl foo\nfoo: .quad 7\n')
        self.run_tool([GNU, '-shared', obj, '-o', 'libfoo.so'])
        (self.root / 'script').write_text('INPUT(-lfoo)')
        (self.root / 'deps.c').write_text('#pragma comment(lib, "foo")\nint dep;\n')
        self.run_tool(['clang', '-fms-extensions', '-c', 'deps.c', '-o', 'deps.o'])
        for lld in [False, True]:
            tails = [['libfoo.so'], ['-L.', '-lfoo'], ['-L.', 'script']]
            if lld:
                tails.append(['-L.', 'deps.o'])
            for tail in tails:
                for linker in self.pair(lld):
                    for mode in [[], ['-shared'], ['--no-dynamic-linker'], ['--dynamic-linker=/lib64/ld-linux-x86-64.so.2']]:
                        # GNU's default executable retains static output selection.
                        prefix = ['-static'] if lld or mode else []
                        self.run_tool([linker, *prefix, '-Bdynamic', *mode, 'entry.o', *tail, '-o', 'out'])
                        self.assertIn('NEEDED', self.read('-dW'))
                        failed = self.run_tool([linker, '-static', *mode, 'entry.o', *tail, '-o', 'out'], False)
                        self.assertNotEqual(failed.returncode, 0, (str(linker), mode, tail, failed.stderr))
                    if not lld:
                        failed = self.run_tool([linker, '-static', '-Bdynamic', 'entry.o', *tail, '-o', 'out'], False)
                        self.assertNotEqual(failed.returncode, 0)

    def test_03_noinhibit_exec_shared_undefined(self):
        obj = self.obj('lib', '.data\n.quad missing\n')
        self.run_tool([GNU, '-shared', obj, '-o', 'lib.so'])
        for lld in [False, True]:
            for linker in self.pair(lld):
                self.run_tool([linker, '--noinhibit-exec', 'entry.o', 'lib.so', '-o', 'out'])
                self.assertTrue((self.root / 'out').is_file())

    def test_04_lld_version_node_validation(self):
        for text in ['V2 { } V1; V1 { };', 'V1 { }; V1 { };']:
            (self.root / 'versions').write_text(text)
            for linker in self.pair(True):
                self.run_tool([linker, '-shared', 'entry.o', '--version-script=versions', '-o', 'out'])
            for linker in self.pair():
                self.assertNotEqual(self.run_tool([linker, '-shared', 'entry.o', '--version-script=versions', '-o', 'out'], False).returncode, 0)

    def test_05_unmatched_push_state_is_accepted(self):
        for lld in [False, True]:
            for linker in self.pair(lld):
                self.run_tool([linker, '--push-state', 'entry.o', '-o', 'out'])
                self.assertNotEqual(self.run_tool([linker, '--pop-state', 'entry.o', '-o', 'out'], False).returncode, 0)

    def test_06_gnu_textrel_warning_default(self):
        obj = self.obj('textrel', '.text\n.quad foo\n.data\n.globl foo\nfoo: .quad 1\n')
        for flags, success in [([], False), (['-z', 'notext'], True), (['--warn-textrel'], False)]:
            for linker in self.pair():
                result = self.run_tool([linker, '-shared', '--fatal-warnings', *flags, obj, '-o', 'out'], False)
                self.assertEqual(result.returncode == 0, success, result.stderr)

    def test_07_lld_executable_dynamic_flags(self):
        self.obj('lib', '.data\n.globl foo\nfoo: .quad 1\n')
        self.run_tool([GNU, '-shared', 'lib.o', '-o', 'lib.so'])
        for linker in self.pair(True):
            for mode in [[], ['-pie'], ['-shared']]:
                self.run_tool([linker, *mode, 'entry.o', 'lib.so', '-z', 'nodelete', '-z', 'nodlopen', '-z', 'initfirst', '-o', 'out'])
                for flag in ['NODELETE', 'NOOPEN', 'INITFIRST']:
                    self.assertIn(flag, self.read('-dW'))

    def test_08_lld_section_headers(self):
        for linker in self.pair(True):
            for flags, omitted in [(['-z', 'nosectionheader'], True), (['-z', 'nosectionheader', '-z', 'sectionheader'], False)]:
                self.run_tool([linker, 'entry.o', *flags, '-o', 'out'])
                data = (self.root / 'out').read_bytes()
                self.assertEqual(struct.unpack_from('<Q', data, 40)[0] == 0, omitted)

    def test_09_gnu_bti_reports_only_when_forced(self):
        obj = self.obj('arm', '.text\n.globl _start\n_start: ret\n', 'aarch64-linux-gnu')
        # A cross GNU linker is optional; the pinned LLD still checks its own policy.
        for force in [False, True]:
            result = self.run_tool([self.root / 'bald', obj, '-z', 'bti-report=error', *(['-z', 'force-bti'] if force else []), '-o', 'out'], False)
            self.assertEqual(result.returncode == 0, not force, result.stderr)
        self.assertNotEqual(self.run_tool([self.root / 'ld.lld', obj, '-z', 'bti-report=error', '-o', 'out'], False).returncode, 0)

    def test_10_lld_bss_rel_ro_is_in_relro(self):
        obj = self.obj('relro', '.section .bss.rel.ro,"aw",@nobits\n.globl ro\nro: .zero 16\n.data\n.quad 1\n.bss\n.zero 16\n')
        for linker in self.pair(True):
            self.run_tool([linker, '-shared', obj, '-o', 'out'])
            address = self.symbols(True)['ro'][0]
            line = next(line for line in self.read('-lW').splitlines() if 'GNU_RELRO' in line)
            fields = line.split()
            start, size = int(fields[2], 16), int(fields[5], 16)
            self.assertTrue(start <= address and address + 16 <= start + size, line)


    def test_12_bare_package_metadata_does_not_consume_input(self):
        for linker in self.pair():
            self.run_tool([linker, '--package-metadata', 'entry.o', '-o', 'out'])
            self.assertIn('_start', self.symbols())
            self.assertNotIn('.note.package', self.read('-SW'))
            self.run_tool([linker, '--package-metadata={"x":1}', 'entry.o', '-o', 'out'])
            self.assertIn('.note.package', self.read('-SW'))


    def test_14_gnu_qmagic_is_ignored(self):
        for linker in self.pair():
            self.run_tool([linker, '-qmagic', 'entry.o', '-o', 'out'])
            self.assertIn('_start', self.symbols())

    def test_15_lld_generic_elf_formats(self):
        for flags in [['--oformat=elf'], ['--format=elf'], ['--format=default'], ['-b', 'elf']]:
            for linker in self.pair(True):
                self.run_tool([linker, *flags, 'entry.o', '-o', 'out'])
                self.assertIn('_start', self.symbols())

    def test_11_just_symbols_keeps_type_and_size(self):
        obj = self.obj('symbols', '.data\n.globl data\n.type data,@object\ndata: .quad 1\n.size data,8\n.text\n.globl func\n.type func,@function\nfunc: ret\n.size func,.-func\n')
        self.run_tool([GNU, obj, '-e', 'func', '-o', 'symbols.exe'])
        for lld in [False, True]:
            for linker in self.pair(lld):
                # This GNU 2.44 build aborts internally with -r and a symbols-only executable.
                for mode in ([[], ['-shared'], ['-r']] if lld else [[], ['-shared']]):
                    self.run_tool([linker, *mode, 'entry.o', '--just-symbols=symbols.exe', '-u', 'data', '-u', 'func', '-o', 'out'])
                    for dynamic in ([False, True] if mode == ['-shared'] else [False]):
                        symbols = self.symbols(dynamic)
                        self.assertEqual(symbols['data'][1:3], (8, 'OBJECT'))
                        self.assertEqual(symbols['func'][1:3], (1, 'FUNC'))

    def test_13_gnu_version_name_symbols(self):
        for local in ['', 'local: *;']:
            (self.root / 'versions').write_text(f'V1 {{ global: _start; {local} }}; V2 {{ }} V1;')
            for linker in self.pair():
                self.run_tool([linker, '-shared', 'entry.o', '--version-script=versions', '-o', 'out'])
                for dynamic in [False, True]:
                    symbols = self.symbols(dynamic)
                    for name in ['V1', 'V2']:
                        self.assertEqual(symbols[f'{name}@@{name}' if dynamic and (linker != GNU or GNU_VERSION >= (2, 44)) else name], (0, 0, 'OBJECT', 'GLOBAL', 'ABS'))
            for linker in self.pair(True):
                self.run_tool([linker, '-shared', 'entry.o', '--version-script=versions', '-o', 'out'])
                self.assertNotIn('V1', self.symbols(True))
        for linker in self.pair():
            self.run_tool([linker, '-shared', 'entry.o', '--defsym=alias=V1', '--version-script=versions', '-o', 'out'])
            self.assertIn('V1@@V1' if linker != GNU or GNU_VERSION >= (2, 44) else 'V1', self.symbols(True))
            self.assertNotIn('alias', self.symbols(True))
        obj = self.obj('collision', '.data\n.globl V1\nV1: .quad 1\n')
        for linker in self.pair():
            self.assertNotEqual(self.run_tool([linker, '-shared', obj, '--version-script=versions', '-o', 'out'], False).returncode, 0)

    def test_13_executable_version_name_symbols(self):
        obj = self.obj('lib', '.data\n.globl data\ndata: .quad 1\n')
        self.run_tool([GNU, '-shared', obj, '-o', 'lib.so'])
        (self.root / 'versions').write_text('V1 { global: _start; local: *; };')
        for linker in self.pair():
            for mode in [[], ['-pie']]:
                self.run_tool([linker, *mode, 'entry.o', 'lib.so', '--version-script=versions', '-o', 'out'])
                self.assertEqual(self.symbols(True)['V1@@V1' if linker != GNU or GNU_VERSION >= (2, 44) else 'V1'], (0, 0, 'OBJECT', 'GLOBAL', 'ABS'))


if __name__ == '__main__':
    unittest.main()
