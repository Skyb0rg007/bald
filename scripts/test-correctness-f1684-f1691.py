#!/usr/bin/env python3
"""Runtime and ELF metadata regressions for F1684–F1691 (Linux x86-64)."""
import os
import re
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()

class Correctness(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-f1684-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'ld').symlink_to(BINARY)

    def run_tool(self, args, ok=True):
        r = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True,
                           text=True, timeout=60, env=dict(os.environ, BALD_CACHE='0', LD_LIBRARY_PATH=str(self.root)))
        if ok:
            self.assertEqual(r.returncode, 0, r.stderr)
        return r

    def source(self, name, source):
        (self.root / name).write_text(source)

    def cc(self, *args):
        return self.run_tool(['gcc', '-B' + str(self.root) + '/', *args])

    def library(self, source, name='a', *args):
        self.source(name+'.c', source)
        self.run_tool(['gcc', '-shared', '-fPIC', name+'.c', '-o', 'lib'+name+'.so', *args])

    def test_f1684(self):
        self.library('extern char __executable_start[]; char *get(void){return __executable_start;}')
        self.source('m.c', 'char *get(void); int main(){return get()[1]!=0x45;}')
        self.cc('-no-pie', 'm.c', '-L.', '-la', '-o', 'out')
        self.run_tool(['./out'])

        self.library('extern char __executable_start[] __attribute__((weak)); char *get(void){return __executable_start;}')
        self.cc('-no-pie', 'm.c', '-L.', '-la', '-o', 'out')
        self.run_tool(['./out'])
        self.source('m.c', '#include <dlfcn.h>\nextern char __executable_start[]; int main(){return dlsym(RTLD_DEFAULT,"__executable_start")!=__executable_start;}')
        self.cc('-no-pie', '-rdynamic', 'm.c', '-ldl', '-o', 'out')
        self.run_tool(['./out'])

    def test_f1685(self):
        self.source('a.s', '.globl _start\n_start: ret\n.data\n.quad __executable_start, __ehdr_start\n')
        self.run_tool(['as', 'a.s', '-o', 'a.o'])
        for options, expected in [(['-Ttext=0x1000000'], '00400000'), (['-Tdata=0x300000'], '00400000'), (['-Ttext=0x1000000', '-Ttext-segment=0x800000'], '00800000')]:
            self.run_tool([self.root / 'ld', 'a.o', *options, '-o', 'out'])
            symbols = self.run_tool(['nm', 'out']).stdout
            self.assertRegex(symbols, '00000000'+expected+r' .* __executable_start')

    def test_f1686(self):
        self.source('m.c', '__attribute__((section(".toc"))) int x=1; __attribute__((section(".got2"))) int y=1; int main(){x++;y++;return x+y!=4;}')
        for mode in ['-pie', '-no-pie', '-static']:
            self.cc(mode, 'm.c', '-o', 'out')
            self.run_tool(['./out'])

    def test_f1687(self):
        self.source('m.c', 'const long big[4] __attribute__((section(".lrodata")))={1,2,3,4}; const long *p=big; int main(){return p[1]!=2;}')
        self.cc('-mcmodel=medium', '-fno-pie', '-no-pie', 'm.c', '-Wl,--section-start=.lrodata=0x100000000', '-o', 'out')
        self.run_tool(['./out'])

        self.source('large.s', '.globl _start\n_start: ret\n.section .lrodata,"a"\n.quad 1\n.section .ldata,"aw"\n.quad 2\n.section .lbss,"aw",@nobits\n.skip 8\n')
        self.run_tool(['as', 'large.s', '-o', 'large.o'])
        self.run_tool([self.root / 'ld', '--section-start=.lrodata=0x9000000', 'large.o', '-o', 'out'])
        sections = self.run_tool(['readelf', '-SW', 'out']).stdout
        addresses = {name: int(addr, 16) for name, addr in re.findall(r'\]\s+(\.\w+)\s+\S+\s+([0-9a-f]+)', sections)}
        self.assertGreaterEqual(addresses['.ldata'], addresses['.lrodata'])
        self.assertLess(addresses['.text'], addresses['.lrodata'])
        self.assertLess(addresses['.lbss'], addresses['.lrodata'])

    def test_f1688(self):
        for name, note in [('a', True), ('b', False)]:
            self.source(name+'.s', '.text\n.globl '+name+'\n'+name+': ret\n'+ ('.section .note.gnu.property,"a",@note\n.p2align 3\n.long 4,16,5\n.asciz "GNU"\n.long 0xc0000000,4,4\n.p2align 3\n' if note else ''))
            self.run_tool(['as', name+'.s', '-o', name+'.o'])
        self.run_tool([self.root / 'ld', '-e', 'a', 'a.o', 'b.o', '-o', 'out'])
        self.assertNotIn('ISA used', self.run_tool(['readelf', '-n', 'out']).stdout)
        self.run_tool([self.root / 'ld', '-e', 'a', 'a.o', '-o', 'out'])
        self.assertIn('ISA used', self.run_tool(['readelf', '-n', 'out']).stdout)

    def test_f1689(self):
        for data in [False, True]:
            definition = 'int pf=5;' if data else 'int pf(void){return 5;}'
            self.library('__attribute__((visibility("protected"))) '+definition)
            self.source('v', 'V2 { global: *; };')
            self.library(definition+' int q(void){return 1;}', 'b', '-Wl,--version-script=v')
            self.source('m.c', ('extern int pf; int main(){return pf!=5;}' if data else 'int pf(void); void *p=(void*)pf; int main(){return pf()!=5 || p!=(void*)pf;}'))
            self.cc('-fno-pic', '-no-pie', 'm.c', '-L.', '-Wl,--no-as-needed', '-la', '-lb', '-o', 'out')
            self.run_tool(['./out'])
            unused = self.run_tool(['gcc', '-B'+str(self.root)+'/', '-fno-pic', '-no-pie', 'm.c', '-L.', '-Wl,--as-needed', '-la', '-lb', '-o', 'out'], ok=False)
            self.assertNotEqual(unused.returncode, 0)
            self.library(definition+' int q(void){return 1;}', 'b')
            rejected = self.run_tool(['gcc', '-B'+str(self.root)+'/', '-fno-pic', '-no-pie', 'm.c', '-L.', '-Wl,--no-as-needed', '-la', '-lb', '-o', 'out'], ok=False)
            self.assertNotEqual(rejected.returncode, 0)

    def test_f1690(self):
        self.source('m.c', 'static int a(void){return 1;} static void *res(void){return a;} int ifn(void) __attribute__((ifunc("res"))); void *p=(void*)ifn; int main(){return ifn()!=1;}')
        self.cc('-fno-pic', '-no-pie', '-Wl,-E', 'm.c', '-o', 'out')
        lines = self.run_tool(['readelf', '--dyn-syms', '-W', 'out']).stdout
        self.assertRegex(lines, r'\s0 FUNC\s+GLOBAL\s+DEFAULT\s+\d+ ifn')
        sections = {int(i): (name, int(addr, 16), int(size, 16)) for i, name, addr, size in re.findall(r'\[\s*(\d+)\]\s+(\S+)\s+\S+\s+([0-9a-f]+)\s+[0-9a-f]+\s+([0-9a-f]+)', self.run_tool(['readelf', '-SW', 'out']).stdout)}
        for line in self.run_tool(['readelf', '-sW', 'out']).stdout.splitlines():
            if line.endswith(' ifn'):
                fields = line.split()
                self.assertEqual(fields[2:4], ['0', 'FUNC'])
                name, addr, size = sections[int(fields[6])]
                self.assertIn(name, ['.plt', '.iplt'])
                self.assertTrue(addr <= int(fields[1], 16) < addr + size)
        self.run_tool(['./out'])

    def test_f1691(self):
        for weak in [False, True]:
            self.library('int x=5; extern int y __attribute__(('+('weak,' if weak else '')+'alias("x"))); int *gety(void){return &y;}')
            self.source('m.c', 'extern int x,y; int *gety(void); int main(){x=7;return y!='+('7' if weak else '5')+' || gety()!=&y;}')
            for flags in [('-fno-pic', '-no-pie'), ('-fPIE', '-pie')]:
                self.cc(*flags, 'm.c', '-L.', '-la', '-o', 'out')
                self.run_tool(['./out'])
                self.assertEqual(self.run_tool(['readelf', '-rW', 'out']).stdout.count('R_X86_64_COPY'), 1 if weak else 2)

    def test_f1691_two_weak_copies_share_the_unreferenced_strong_definition(self):
        self.library('int original=5; extern int x __attribute__((weak,alias("original"))); extern int y __attribute__((weak,alias("original")));')
        self.source('m.c', 'extern int x,y; int main(){x=7;return y!=7;}')
        for flags in [('-fno-pic', '-no-pie'), ('-fPIE', '-pie')]:
            self.cc(*flags, 'm.c', '-L.', '-la', '-o', 'out')
            self.run_tool(['./out'])
            self.assertEqual(self.run_tool(['readelf', '-rW', 'out']).stdout.count('R_X86_64_COPY'), 1)

if __name__ == '__main__':
    unittest.main()
