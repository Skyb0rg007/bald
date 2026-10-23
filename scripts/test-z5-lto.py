#!/usr/bin/env -S uv run --managed-python --script
"""ELF LTO correctness regressions. Usage: test-z5-lto.py BALD [test names]."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()


class Lto(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory(prefix='bald-z5-')
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name)
        for name in ['bald', 'ld.lld']:
            (self.root / name).symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off', DEBUGINFOD_URLS='')

    def tool(self, *args, code=0):
        result = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                                capture_output=True, text=True, timeout=90)
        self.assertEqual(result.returncode, code, f'{args}\n{result.stdout}\n{result.stderr}')
        return result.stdout

    def source(self, name, text, cc='clang', flags=()):
        (self.root / name).write_text(text)
        output = name + '.o'
        self.tool(cc, '-c', *flags, name, '-o', output)
        return output

    def link(self, lld, *args):
        self.tool(self.root / ('ld.lld' if lld else 'bald'), '--no-fork', '-o', 'out', *args)

    def symbols(self):
        return self.tool('readelf', '-sW', 'out')

    def modes(self):
        return [('gcc', '-flto'), ('clang', '-flto=full'), ('clang', '-flto=thin')]

    def test_Z5_1_alias_and_script_override(self):
        entry = self.source('entry.s', '.text\n.globl _start\n_start: call callfoo\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        (self.root / 'assign.ld').write_text('foo = bar;\n')
        for cc, flag in self.modes():
            ir = self.source('ir.c', 'int foo(void){return 1;} int bar(void){return 2;}\n', cc, [flag, '-O2'])
            caller = self.source('caller.c', 'int foo(void); int callfoo(void){return foo();}\n', cc, [flag, '-O2'])
            for lld in [False, True]:
                for option in ['--defsym=foo=bar', 'assign.ld']:
                    with self.subTest(cc=cc, flag=flag, lld=lld, option=option):
                        self.link(lld, entry, caller, ir, option)
                        # GCC retains its inline copy even with PREEMPTED_REG, as GNU ld 2.44.
                        self.tool(self.root / 'out', code=1 if cc == 'gcc' else 2)

    def test_Z5_2_numeric_override(self):
        entry = self.source('entry.s', '.text\n.globl _start\n_start: call value\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for cc, flag in self.modes():
            ir = self.source('ir.c', 'int bar=1; long value(void){return (long)&bar;}\n', cc, [flag, '-O2', '-fno-pic', '-fno-pie'])
            for lld in [False, True]:
                with self.subTest(cc=cc, flag=flag, lld=lld):
                    self.link(lld, entry, ir, '--defsym=bar=0x1234')
                    self.tool(self.root / 'out', code=0x34)
                    rows = [s for s in self.symbols().splitlines() if s.split()[-1:] == ['bar']]
                    self.assertEqual(len(rows), 1, rows)
                    self.assertIn('ABS', rows[0])

    def test_Z5_3_ir_visibility_survives(self):
        for cc, flag in self.modes():
            for visibility in ['hidden', 'protected']:
                for weak in [False, True]:
                    declaration = ('__attribute__((weak)) int value=3;' if weak else 'extern int value;')
                    ir = self.source('ir.c', f'__attribute__((visibility("{visibility}"))) {declaration}\n__attribute__((weak)) int *address(void){{return &value;}} int other(void){{return 0;}}\n', cc, [flag, '-O0', '-fPIC'])
                    native = self.source('native.c', 'int value=7; int *address(void){return 0;}\n', flags=['-fPIC'])
                    for lld in [False, True]:
                        with self.subTest(cc=cc, flag=flag, visibility=visibility, weak=weak, lld=lld):
                            self.link(lld, '-shared', ir, native)
                            rows = [s.split() for s in self.symbols().splitlines() if s.split()[-1:] == ['value']]
                            self.assertTrue(rows)
                            if visibility == 'hidden':
                                self.assertTrue(all('LOCAL' in r or 'HIDDEN' in r for r in rows), rows)
                            elif cc == 'gcc' and not weak:
                                # GCC's plugin reports DEFAULT for protected undefineds.
                                self.assertTrue(all('DEFAULT' in r for r in rows), rows)
                            else:
                                self.assertTrue(all('PROTECTED' in r for r in rows), rows)

    def test_Z5_5_codegen_weak_reference(self):
        strong = self.source('strong.c', 'extern int missing(void); int call(void){return missing();}\n', 'gcc', ['-O2', '-flto', '-fPIC'])
        weak = self.source('weak.c', '__attribute__((weak)) int missing(void); int maybe(void){return missing ? missing() : 0;}\n', 'gcc', ['-O2', '-flto', '-fPIC'])
        self.link(False, '-shared', weak, strong)
        rows = [s.split() for s in self.symbols().splitlines() if s.split()[-1:] == ['missing']]
        self.assertTrue(rows)
        self.assertTrue(all('WEAK' in r and 'UND' in r for r in rows), rows)


if __name__ == '__main__':
    unittest.main()
