#!/usr/bin/env python3
"""GNU export, boundary, IFUNC and zero-sized copy regression witnesses."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()

class Repairs(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        for mode in ('gnu', 'lld'):
            directory = self.root / mode
            directory.mkdir()
            (directory / 'ld').symlink_to(BINARY)
        # Select the LLD personality through argv[0].
        (self.root / 'lld' / 'ld').unlink()
        (self.root / 'ld.lld').symlink_to(BINARY)
        (self.root / 'lld' / 'ld').write_text('#!/bin/sh\nexec "' + str(self.root / 'ld.lld') + '" "$@"\n')
        (self.root / 'lld' / 'ld').chmod(0o755)

    def run_cmd(self, *args, ok=True):
        p = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True,
                           env=dict(os.environ, BALD_CACHE='off'), timeout=90)
        if ok:
            self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
        return p

    def source(self, name, text):
        p = self.root / name
        p.write_text(text)
        return p

    def cc(self, mode, *args, ok=True):
        # GNU symlink spelling is ld; LLD needs explicit --ld-path.
        return self.run_cmd('gcc', '-B' + str(self.root / mode) + '/', *args, ok=ok)

    def test_F1588(self):
        for name, renamed in [('s1', '__wrap_s1'), ('__real_s1', 's1')]:
            self.source('lib.c', f'extern long {name} __attribute__((weak)); long *lib_s1(void){{return &{name};}}')
            self.run_cmd('gcc', '-shared', '-fPIC', 'lib.c', '-o', 'libl.so')
            self.source('main.c', 'long s1=5, __wrap_s1=9, __real_s1=7; long *lib_s1(void); int main(){return lib_s1()!=0;}')
            for mode, expected in [('gnu', 0), ('lld', 1)]:
                self.cc(mode, 'main.c', '-L.', '-ll', '-Wl,-rpath,$ORIGIN,--wrap=s1', '-o', 'out')
                self.assertEqual(self.run_cmd('./out', ok=False).returncode, expected)
                syms = self.run_cmd('nm', '-D', 'out').stdout.decode()
                self.assertIn(' ' + (renamed if mode == 'gnu' else name) + '\n', syms)
                self.assertNotIn(' ' + (name if mode == 'gnu' else renamed) + '\n', syms)

    def test_F1589(self):
        self.source('m.s', '.globl _start\n.text\n_start: ret\n.section myset,"a"\n.long 0\n.data\ny: .long 0\n.bss\nx: .zero 64\n.data\n.quad _end, _edata, __bss_start\n')
        self.run_cmd('as', 'm.s', '-o', 'm.o')
        for addr in ('0x200000', '0x800000', '0x2000000'):
            for linker in ('ld', str(self.root / 'gnu/ld')):
                self.run_cmd(linker, 'm.o', '-o', 'out', '--section-start=myset='+addr)
                syms = {line.split()[2]: int(line.split()[0], 16) for line in self.run_cmd('nm', 'out').stdout.decode().splitlines() if len(line.split()) == 3}
                self.assertEqual(syms['_edata'], syms['__bss_start'])
                self.assertGreaterEqual(syms['_end'], syms['x'] + 64)
                self.assertLess(syms['_end'], 0x800000)

    def test_F1590(self):
        self.source('lib.c', 'static long impl(long x){return x+1;} static void *res(void){return (void*)impl;} long ifn(long) __attribute__((ifunc("res"))); long lib_call(long x){return ifn(x);}')
        self.source('main.c', 'long ifn(long x){return x+100;} long lib_call(long); int main(){return lib_call(2)!=3;}')
        self.source('dl', '{ lib_call; };')
        for option in ('-Bsymbolic-functions', '--dynamic-list=dl', '--dynamic-list-data'):
            for plt in (False, True):
                self.cc('gnu', '-shared', '-O2', '-fPIC', '-fplt' if plt else '-fno-plt', 'lib.c', '-Wl,'+option, '-o', 'libl.so')
                rels = self.run_cmd('readelf', '-rW', 'libl.so').stdout.decode()
                self.assertIn('JUMP_SLOT' if plt else 'IRELATIVE', rels)
                self.cc('gnu', 'main.c', '-L.', '-ll', '-Wl,-rpath,$ORIGIN', '-o', 'out')
                self.assertEqual(self.run_cmd('./out', ok=False).returncode, int(plt))

    def test_F1591(self):
        self.source('lib.c', 'int zero[0]; int *lib_zero(void){return zero;}')
        self.run_cmd('gcc', '-shared', '-fPIC', 'lib.c', '-o', 'libl.so')
        self.source('main.c', 'extern int zero[]; int *lib_zero(void); int main(){return zero!=lib_zero();}')
        self.cc('gnu', '-fno-pic', '-no-pie', 'main.c', '-L.', '-ll', '-Wl,-rpath,$ORIGIN', '-o', 'out')
        self.run_cmd('./out')
        self.assertNotIn('COPY', self.run_cmd('readelf', '-rW', 'out').stdout.decode())
        self.assertIn(' zero', self.run_cmd('nm', '-D', 'out').stdout.decode())
        self.assertNotEqual(self.cc('lld', '-fno-pic', '-no-pie', 'main.c', '-L.', '-ll', '-o', 'bad', ok=False).returncode, 0)

    def test_F1591_empty_bss(self):
        self.source('lib.c', 'int zero[0]; int *lib_zero(void){return zero;}')
        for target, machine, instructions in [
            ('aarch64-linux-gnu', 'aarch64linux', 'adrp x0, zero\nadd x0, x0, :lo12:zero\nret'),
            ('x86_64-linux-gnu', 'elf_x86_64', 'mov $zero, %rax\nret'),
        ]:
            self.run_cmd('clang', '--target='+target, '-fPIC', '-c', 'lib.c', '-o', 'lib.o')
            self.run_cmd(self.root / 'gnu/ld', '-m', machine, '-shared', 'lib.o', '-o', 'libl.so')
            self.source('m.s', '.text\n.globl _start\n_start: '+instructions+'\n')
            self.run_cmd('clang', '--target='+target, '-c', 'm.s', '-o', 'm.o')
            self.run_cmd(self.root / 'gnu/ld', '-m', machine, 'm.o', 'libl.so', '-o', 'out')
            symbols = self.run_cmd('readelf', '--dyn-syms', '-W', 'out').stdout.decode()
            zero = next(line.split() for line in symbols.splitlines() if line.endswith(' zero'))
            self.assertEqual(zero[2], '0')
            self.assertNotEqual(zero[6], 'UND')
            sections = self.run_cmd('readelf', '-SW', 'out').stdout.decode()
            self.assertRegex(sections, r'\[\s*' + zero[6] + r'\]\s+\.bss\s')
            self.assertNotIn('COPY', self.run_cmd('readelf', '-rW', 'out').stdout.decode())

if __name__ == '__main__':
    unittest.main()
