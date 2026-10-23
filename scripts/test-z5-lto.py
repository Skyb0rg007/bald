#!/usr/bin/env -S uv run --managed-python --script
"""ELF LTO correctness regressions. Usage: test-z5-lto.py BALD [test names]."""
import os
import platform
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()


@unittest.skipUnless(sys.platform == 'linux' and platform.machine() == 'x86_64', 'requires x86-64 Linux and GCC/LLVMgold')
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
                        self.link(lld, option, entry, caller, ir)
                        # GCC retains its inline copy even with PREEMPTED_REG, as GNU ld 2.44.
                        self.tool(self.root / 'out', code=1 if cc == 'gcc' else 2)

    def test_Z5_2_numeric_override(self):
        entry = self.source('entry.s', '.text\n.globl _start\n_start: call value\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for cc, flag in self.modes():
            ir = self.source('ir.c', 'int bar=1; long value(void){return (long)&bar;}\n', cc, [flag, '-O2', '-fno-pic', '-fno-pie'])
            for lld in [False, True]:
                with self.subTest(cc=cc, flag=flag, lld=lld):
                    self.link(lld, '--defsym=bar=0x1234', entry, ir)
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

    def test_Z5_7_gnu_keeps_library_needed_before_optimization(self):
        library = self.source('lib.c', 'int value=7; int *address(void){return 0;}\n', flags=['-fPIC'])
        self.tool('ld', '-shared', '-soname', 'libvalue.so', '-o', 'libvalue.so', library)
        native = self.source('native.c', 'int unused(void){return 0;}\n', flags=['-fPIC'])
        for cc, flag in self.modes():
            ir = self.source('ir.c', 'extern int value; __attribute__((weak)) int unused(void){return value;} int main(void){return 0;}\n', cc, [flag, '-O0', '-fPIC'])
            for lld in [False, True]:
                with self.subTest(cc=cc, flag=flag, lld=lld):
                    self.link(lld, '-shared', ir, native, '--as-needed', 'libvalue.so')
                    self.assertEqual('libvalue.so' in self.tool('readelf', '-dW', 'out'), not lld)

    def test_Z5_9_lld_ignores_collect2_plugin(self):
        entry = self.source('entry.c', 'void _start(void){}\n', flags=['-flto'])
        plugin = self.tool('gcc', '-print-file-name=liblto_plugin.so').strip()
        self.link(True, '-plugin', plugin, '-plugin-opt=/not/a/lto-wrapper',
                  '-plugin-opt=-fresolution=/not/a/resolution', '-plugin-opt=-pass-through=-lmissing', entry)

    def test_Z5_4_multiple_plugins_keep_their_options(self):
        entry = self.source('entry.s', '.text\n.globl _start\n_start: call gcc_func\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        gcc = self.tool('gcc', '-print-file-name=liblto_plugin.so').strip()
        llvm = Path(self.tool(os.environ.get('LLVM_CONFIG', 'llvm-config'), '--libdir').strip()) / 'LLVMgold.so'
        for flag in ['-flto=full', '-flto=thin']:
            a = self.source('gcc.c', 'int llvm_func(void); int gcc_func(void){return llvm_func()+10;}\n', 'gcc', ['-flto', '-O2'])
            b = self.source('llvm.c', 'int llvm_func(void){return 7;}\n', flags=[flag, '-O2'])
            for reverse in [False, True]:
                plugins = [('-plugin', gcc, '-plugin-opt=-fresolution=mixed.res'), ('-plugin', str(llvm), '-plugin-opt=O2', '-plugin-opt=jobs=1')]
                if reverse:
                    plugins.reverse()
                with self.subTest(flag=flag, reverse=reverse):
                    self.link(False, entry, a, b, *(arg for plugin in plugins for arg in plugin))
                    self.tool(self.root / 'out', code=17)

    def test_Z5_6_codegen_rescans_after_ir_extraction(self):
        entry = self.source('entry.s', '.text\n.globl _start\n_start: call run\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        ir = self.source('ir.c', 'int foo(void); int run(void){char buf[8192]={0}; __asm__ volatile(""::"r"(buf):"memory"); return foo();}\n', 'gcc', ['-flto', '-O2', '-mstringop-strategy=libcall'])
        first = self.source('first.c', 'void *memset(void *p,int c,unsigned long n){return p;}\n', flags=['-fno-builtin'])
        later = self.source('later.c', 'int foo(void){return 7;} void *memset(void *p,int c,unsigned long n){return p;}\n', flags=['-fno-builtin'])
        self.tool('ar', 'rcs', 'first.a', first)
        self.tool('ar', 'rcs', 'later.a', later)
        self.link(False, entry, ir, 'first.a', 'later.a')
        self.tool(self.root / 'out', code=7)


if __name__ == '__main__':
    unittest.main()
