#!/usr/bin/env python3
"""Runtime/cold-link controls for round-2 ELF re-placement contracts."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()

class Transitions(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-replace-round2-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root/'ld.lld').symlink_to(BINARY)
        self.flags = ['-pie']
        self.cflags = ['-O1', '-fPIE', '-ffunction-sections', '-fdata-sections']

    def run_tool(self, args, ok=True, cold=False):
        result = subprocess.run(list(map(str,args)), cwd=self.root, capture_output=True,
            text=True, timeout=90, env=dict(os.environ,
            BALD_CACHE='0' if cold else str(self.root/'cache'), DEBUGINFOD_URLS=''))
        if ok: self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def compile(self, name, source):
        suffix = '.cc' if name.endswith('.cc') else '.c'
        path = self.root/name
        path.write_text(source)
        self.run_tool(['clang++' if suffix == '.cc' else 'clang', *self.cflags,
                       '-c', name, '-o', path.with_suffix('.o').name])

    def link(self, objects, cold=False, ok=True, cpp=False):
        return self.run_tool(['clang++' if cpp else 'clang', '--ld-path='+str(self.root/'ld.lld'),
            *self.flags, '-Wl,--incremental,--stats,--no-fork,--threads=1', *objects,
            '-o', 'cold' if cold else 'out'], ok=ok, cold=cold)

    def same(self, objects, expected, cpp=False, replaces=None):
        warm = self.link(objects, cpp=cpp)
        if replaces is not None:
            self.assertEqual('replace-link:' in warm.stderr, replaces, warm.stderr)
        self.link(objects, cold=True, cpp=cpp)
        actual = self.run_tool([self.root/'out']).stdout
        self.assertEqual(actual, self.run_tool([self.root/'cold']).stdout)
        self.assertEqual(actual.strip(), expected)
        return warm

    def base(self, source, main='int f(int);int main(){printf("%d\\n",f(2));}'):
        self.compile('m.c', '#include <stdio.h>\n'+main)
        self.compile('a.c', source)

    def test_dropped_weak_alias(self):
        self.base('int f(int x){return x*3;} int hook(int) __attribute__((alias("f")));', 'int f(int);extern int hook(int) __attribute__((weak));int main(){printf("%d %d\\n",f(2),hook?hook(1):-1);}')
        self.link(['m.o','a.o'])
        self.compile('a.c','volatile int s;int f(int x){s=x;return x*3;}')
        self.compile('m.c','#include <stdio.h>\nint f(int);extern int hook(int) __attribute__((weak));int main(){printf("%d %d!\\n",f(2),hook?hook(1):-1);}')
        self.same(['m.o','a.o'],'6 -1!')

    def test_old_ifunc(self):
        for flags in (['-pie'], ['-no-pie'], ['-static-pie']):
            self.flags = flags
            self.base('static int impl(int x){return x+100;} static void *res(void){return impl;} int f(int) __attribute__((ifunc("res")));')
            self.link(['m.o','a.o'])
            self.compile('a.c','int f(int x){return x+2;}')
            self.same(['m.o','a.o'],'4',replaces=False)

    def test_pulled_provider_rebinds_weak(self):
        for flags in (['-pie'], ['-no-pie'], ['-static-pie']):
            self.flags=flags
            self.base('int f(int x){return x*3;}', 'int f(int);extern int hook(int) __attribute__((weak));int main(){printf("%d %d\\n",f(2),hook?hook(1):-1);}')
            self.compile('h.c','int hook(int x){return x+100;}')
            self.run_tool(['ar','rcs','libh.a','h.o'])
            self.link(['m.o','a.o','libh.a'])
            self.compile('a.c','int hook(int);int f(int x){return hook(x);}')
            self.same(['m.o','a.o','libh.a'],'102 101',replaces=False)

    def test_local_entry_identity(self):
        self.cflags=['-O1','-fPIC','-fno-semantic-interposition']
        for sections in ([], ['-ffunction-sections']):
            self.cflags += sections
            self.base('int core(int x){volatile int r=x;return r*3+1;} int f(int x){return core(x);} int (*addr(void))(int){return core;}', 'int core(int),f(int);int (*addr(void))(int);int main(){printf("%d %d\\n",f(5),addr()==core);}')
            self.link(['m.o','a.o'])
            self.compile('a.c','int core(int x){volatile int r=x;for(int i=0;i<x;i++)r+=i*3;return r*3+1;} int f(int x){return core(x)+1;} int (*addr(void))(int){return core;}')
            self.same(['m.o','a.o'],'107 1')

    def test_retained_unit_order(self):
        self.compile('m.c','#include <stdio.h>\nint f(int);int main(){printf("%d\\n",f(2));}')
        for name,body in [('a',10),('b',20),('c',30)]:
            self.compile(name+'.c',f'__attribute__((weak)) int f(int x){{return x*{body};}}')
            shutil.copy(self.root/(name+'.o'),self.root/(name+'.rcgu.o'))
        self.link(['m.o','a.rcgu.o','b.rcgu.o'])
        self.same(['m.o','c.rcgu.o','b.rcgu.o','a.rcgu.o'],'60',replaces=False)

    def test_visibility_transitions(self):
        self.compile('d.c','extern int hook(int) __attribute__((weak));int probe(void){return hook?hook(1):-1;}')
        self.run_tool(['clang','-shared','-fPIC','d.c','-o','libd.so'])
        self.flags += ['-Wl,-rpath,$ORIGIN']
        for before, after, expected in [('hidden','default','102 101'),('default','hidden','102 -1')]:
            self.base(f'__attribute__((visibility("{before}"))) int hook(int x){{return x+100;}} int f(int x){{return hook(x);}}', 'int f(int),probe(void);int main(){printf("%d %d\\n",f(2),probe());}')
            self.link(['m.o','a.o','./libd.so'])
            self.compile('a.c',f'__attribute__((visibility("{after}"))) int hook(int x){{volatile int r=x;return r+100;}} int f(int x){{return hook(x);}}')
            self.same(['m.o','a.o','./libd.so'],expected,replaces=False)

    def test_pe_retained_unit_order(self):
        for name, source in [('m','extern int pick; void entry(void){volatile int x=pick;(void)x;}'),('a','__declspec(selectany) int pick=10;'),('b','__declspec(selectany) int pick=20;'),('c','int extra=30;')]:
            (self.root/(name+'.c')).write_text(source)
            self.run_tool(['clang','--target=x86_64-w64-windows-gnu','-c',name+'.c','-o',name+'.rcgu.o'])
        def link(objects, cold=False):
            return self.run_tool([BINARY,'-m','i386pep','--entry','entry','--subsystem','console','--incremental','--stats','--no-fork',*objects,'-o','cold.exe' if cold else 'out.exe'],cold=cold)
        link(['m.rcgu.o','a.rcgu.o','b.rcgu.o'])
        warm=link(['m.rcgu.o','c.rcgu.o','b.rcgu.o','a.rcgu.o'])
        self.assertNotIn('replace-link:',warm.stderr)
        link(['m.rcgu.o','c.rcgu.o','b.rcgu.o','a.rcgu.o'],True)
        def data(name):
            return self.run_tool(['llvm-objdump','-s','-j','.data',name]).stdout.split('Contents of section .data:')[1]
        self.assertEqual(data('out.exe'),data('cold.exe'))

if __name__ == '__main__': unittest.main()
