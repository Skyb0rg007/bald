#!/usr/bin/env python3
"""F25/F27 differential loader and dependent-library closure checks.

Usage: python3 scripts/test-f25-f33-elf.py BALD [unittest selectors].
"""
import ctypes
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY = Path(sys.argv.pop(1)).resolve()
LLD = reference_lld('ld.lld')


class Contracts(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory(prefix='bald-f25-33-')
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        (self.root / 'ld.lld').symlink_to(BINARY)
        self.env = dict(os.environ, BALD_CACHE='off')

    def run_tool(self, *args, ok=True, **kw):
        p = subprocess.run(list(map(str, args)), cwd=self.root, env=self.env,
                           capture_output=True, text=True, timeout=90, **kw)
        if ok:
            self.assertEqual(p.returncode, 0, (args, p.stderr))
        return p

    def cc(self, name, source, *flags):
        (self.root / (name + '.c')).write_text(source)
        self.run_tool('clang', '-c', name + '.c', '-o', name + '.o', *flags)
        return name + '.o'

    def test_f27_recursive_archive_closure(self):
        (self.root / 'first').mkdir()
        (self.root / 'second').mkdir()
        entry = self.cc('entry', 'int a(void); void _start(void) { '
                        '__asm__ volatile("syscall"::"a"(60L),"D"((long)a()):"rcx","r11","memory"); }',
                        '-O2', '-fno-stack-protector', '-fno-pic')
        for mode in [[], ['-flto=full'], ['-flto=thin']]:
            for thin in [False, True]:
                with self.subTest(mode=mode, thin=thin):
                    a = self.cc('a', '#pragma comment(lib,"b")\nint b(void); int a(void){return b()+1;}',
                                '-fms-extensions', *mode)
                    b = self.cc('b', '#pragma comment(lib,"c")\nint c(void); int b(void){return c()+1;}',
                                '-fms-extensions', *mode)
                    c = self.cc('c', '#pragma comment(lib,"b")\nint c(void){return 40;}',
                                '-fms-extensions', *mode)
                    dead = self.cc('dead', '#pragma comment(lib,"missing")\nint dead(void){return 0;}',
                                   '-fms-extensions', *mode)
                    shadow = self.cc('shadow', 'int c(void){return 90;}', *mode)
                    for archive, objects in [('a.a', [a, dead]), ('first/libb.a', [b]),
                                             ('first/libc.a', [c]), ('second/libc.a', [shadow])]:
                        (self.root / archive).unlink(missing_ok=True)
                        self.run_tool('llvm-ar', 'rcsT' if thin else 'rcs', archive, *objects)
                    for linker in [LLD, self.root / 'ld.lld']:
                        self.run_tool(linker, '-Lfirst', '-Lsecond', entry, 'a.a', '-o', 'out')
                        if linker != LLD:
                            self.env['BALD_CACHE'] = str(self.root/'closure.cache')
                            self.run_tool(linker, '-Lfirst', '-Lsecond', entry, 'a.a', '-o', 'out')
                            warm = (self.root/'out').read_bytes()
                            self.env['BALD_CACHE'] = 'off'
                            self.run_tool(linker, '-Lfirst', '-Lsecond', entry, 'a.a', '-o', 'out')
                            self.assertEqual(warm,(self.root/'out').read_bytes())
                        result = self.run_tool(self.root / 'out', ok=False)
                        self.assertEqual(result.returncode, 42, result.stderr)
                        # Reversing adjacent search dirs must change the provider.
                        self.run_tool(linker, '-Lsecond', '-Lfirst', entry, 'a.a', '-o', 'out')
                        self.assertEqual(self.run_tool(self.root / 'out', ok=False).returncode, 92)
                        bad = self.run_tool(linker, '--no-dependent-libraries', entry, 'a.a', '-o', 'bad', ok=False)
                        self.assertNotEqual(bad.returncode, 0)

    def test_f25_version_nodes_and_native_lookup(self):
        obj = self.cc('exports', 'int foo(void){return 41;} int bar(void){return 42;}')
        scripts = [
            'V1 { global: foo; }; V2 { global: bar; } V1;',
            'V1 { global: foo; }; V1 { global: bar; };',
            'V2 { global: bar; } V1; V1 { global: foo; };',
            'V1 { global: foo; } V2; V2 { global: bar; } V1;',
            'V1 { global: foo; } V1; V2 { global: bar; } V1;',
        ]
        dl = ctypes.CDLL(None)
        dl.dlvsym.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p]
        dl.dlvsym.restype = ctypes.c_void_p
        for index, script in enumerate(scripts):
            (self.root / 'versions').write_text(script)
            snapshots = []
            for which, linker in enumerate([LLD, self.root / 'ld.lld']):
                name = f'lib{index}-{which}.so'
                self.run_tool(linker, '-shared', obj, '--version-script=versions', '-soname', 'test.so', '-o', name)
                text = self.run_tool('readelf', '-VW', name).stdout
                # Decode every definition's index, auxiliary names and count.
                records = []
                for block in re.split(r'(?=  0x[0-9a-f]+: Rev:)', text)[1:]:
                    head = re.search(r'Flags: (.*?)\s+Index: (\d+)\s+Cnt: (\d+)\s+Name: (\S+)', block)
                    if head:
                        parents = re.findall(r'Parent \d+: (\S+)', block)
                        self.assertEqual(int(head[3]), 1 + len(parents))
                        records.append((*head.groups(), parents))
                snapshots.append(records)
                library = ctypes.CDLL(str(self.root / name))
                for symbol, expected in [('foo', 41), ('bar', 42)]:
                    function = getattr(library, symbol)
                    self.assertEqual(function(), expected)
                    # A named version must resolve to the same selected definition.
                    versions = re.findall(rf'\b{symbol}@@?(\w+)', self.run_tool('readelf', '--dyn-syms', '-W', name).stdout)
                    self.assertTrue(versions)
                    address = dl.dlvsym(library._handle, symbol.encode(), versions[0].encode())
                    self.assertTrue(address)
                    self.assertEqual(ctypes.CFUNCTYPE(ctypes.c_int)(address)(), expected)
            self.assertEqual(*snapshots, script)


    def test_f25_explicit_default_protected_and_dynamic_list(self):
        obj = self.cc('symver', 'int implementation(void){return 43;} '
                      '__asm__(".protected implementation\\n.symver implementation,api@@V2");')
        (self.root/'versions').write_text('V1 { global: implementation; api; }; V2 { global: api; } V1;')
        (self.root/'dynamic').write_text('{ api; };')
        for linker in [LLD,self.root/'ld.lld']:
            for dynamic in [[],['--dynamic-list=dynamic']]:
                self.run_tool(linker,'-shared',obj,'--version-script=versions',*dynamic,'-o','symver.so')
                symbols = self.run_tool('readelf','--dyn-syms','-W','symver.so').stdout
                self.assertIn('api@@V2',symbols)
                self.assertIn('PROTECTED',symbols)
                lib = ctypes.CDLL(str(self.root/'symver.so'))
                self.assertEqual(lib.api(),43)


    def test_f25_gnu_parent_auxiliary_chains(self):
        obj = self.cc('parents','int foo(void){return 41;} int bar(void){return 42;}')
        # GNU accepts multiple parents; pinned LLD accepts only one.
        (self.root/'parents').write_text('V1 { global: foo; }; V2 { global: bar; } V1; V3 {} V1; V4 {} V2 V3;')
        candidate = self.root/'bald'
        candidate.symlink_to(BINARY)
        for linker in [os.environ.get('BALD_REFERENCE_GNU_LD','ld'),candidate]:
            self.run_tool(linker,'-shared',obj,'--version-script=parents','-o','parents.so')
            text = self.run_tool('readelf','-VW','parents.so').stdout
            self.assertRegex(text,r'Cnt: 3\s+Name: V4')
            self.assertIn('Parent 1: V3',text)
            self.assertIn('Parent 2: V2',text)


if __name__ == '__main__':
    unittest.main()
