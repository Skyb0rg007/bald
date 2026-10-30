#!/usr/bin/env python3
"""Focused real-object regressions for F1462--F1470; pass the Bald binary."""
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import unittest

BINARY = Path(sys.argv.pop(1)).resolve()


class Contracts(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix='bald-f1462-')
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.lld = self.root / 'ld.lld'
        self.lld.symlink_to(BINARY)

    def run_tool(self, *args, ok=True):
        p = subprocess.run(list(map(str, args)), cwd=self.root,
                           env=dict(os.environ, BALD_CACHE='off'),
                           capture_output=True, text=True, timeout=120)
        if ok:
            self.assertEqual(p.returncode, 0, f'{args}\n{p.stderr}')
        return p

    def write(self, name, text):
        (self.root / name).write_text(text)
        return name

    def obj(self, name, source, target='x86_64-linux-gnu'):
        self.write(name + '.s', source)
        self.run_tool('clang', '--target=' + target, '-c', name + '.s', '-o', name + '.o')
        return name + '.o'

    def link(self, *args, lld=False, ok=True):
        return self.run_tool(self.lld if lld else BINARY, *args, '-o', 'image', ok=ok)

    def read(self, *args):
        return self.run_tool('readelf', *args, 'image').stdout

    def sections(self):
        rows = self.read('-SW')
        return {m[0]: int(m[1], 16) for m in re.findall(
            r'\[\s*\d+\]\s+(\S+)\s+\S+\s+([0-9a-f]+)', rows)}

    def test_F1462_archive_bstatic_is_not_static_output(self):
        main = self.obj('main', '.text\n.globl _start\n_start: call h\nret\n')
        shared = self.obj('h', '.text\n.globl h\nh: ret\n')
        self.run_tool('ld', '-shared', '-soname', 'libh.so', shared, '-o', 'libh.so')
        self.run_tool('ar', 'rcs', 'mix.a', 'libh.so')
        self.link(main, '-Bstatic', 'mix.a', '-Bdynamic')
        self.assertIn('[libh.so]', self.read('-dW'))
        self.assertNotEqual(self.link('-static', main, 'mix.a', ok=False).returncode, 0)
        self.assertNotEqual(self.link(main, '-Bstatic', 'libh.so', ok=False).returncode, 0)

    def test_F1463_pe_script_binary_opened_name(self):
        self.write('sub.dat', 'hello')
        self.write('input.ld', 'TARGET(binary) INPUT(sub.dat)')
        main = self.obj('pe', '.text\n.globl entry\nentry: ret\n.data\n.quad _binary___sub_dat_start\n',
                        'x86_64-windows-gnu')
        self.link('-m', 'i386pep', '--entry', 'entry', main, 'input.ld')
        symbols = self.run_tool('objdump', '-t', 'image').stdout
        self.assertIn('_binary___sub_dat_start', symbols)
        self.link('-m', 'i386pep', '--entry', 'entry', self.obj('pe2',
                  '.text\n.globl entry\nentry: ret\n.data\n.quad _binary_sub_dat_start\n',
                  'x86_64-windows-gnu'), '-b', 'binary', 'sub.dat')

    def test_F1464_lld_script_searched_needed_name(self):
        (self.root / 'lib').mkdir()
        shared = self.obj('h', '.text\n.globl h\nh: ret\n')
        self.run_tool('ld', '-shared', shared, '-o', 'lib/libh.so')
        main = self.obj('main', '.text\n.globl _start\n_start: call h\nret\n')
        for script in ['INPUT(libh.so)', 'GROUP(libh.so)',
                       'SEARCH_DIR(lib) INPUT(libh.so)']:
            self.write('input.ld', script)
            for lld in [True, False]:
                self.link(main, 'input.ld', '-Llib', lld=lld)
                self.assertIn('[libh.so]' if lld else '[lib/libh.so]', self.read('-dW'))
        self.write('input.ld', 'INPUT(lib/libh.so)')
        self.link(main, 'input.ld', lld=True)
        self.assertIn('[lib/libh.so]', self.read('-dW'))

    def test_F1465_magic_disables_script_relro(self):
        obj = self.obj('a', '.text\n.globl _start\n_start: ret\n'
                       '.section .init_array,"aw",@init_array\n.quad 1\n'
                       '.section .data.a,"aw"\n.quad 2\n.section .rodata.b,"a"\n.byte 3\n')
        script = self.write('s.ld', 'SECTIONS { . = 0x400000; .text : { *(.text) } '
                            '.o6 : AT(0x800000) { *(.data.*) } .od : { *(.rodata.b) } }')
        for flag in ['-n', '-N']:
            self.link(flag, '-T', script, obj, lld=True)
            sec = self.sections()
            self.assertEqual(sec['.o6'], 0x400001)
            self.assertEqual(sec['.init_array'], 0x400009)
            self.assertNotIn('GNU_RELRO', self.read('-lW'))

    def test_F1466_empty_synthetic_insert_anchors(self):
        obj = self.obj('a', '.text\n.globl _start\n_start: ret\n'
                       '.section .rodata,"a"\n.quad 1\n.data\n.quad 2\n'
                       '.section .foo,"aw"\n.quad 5\n')
        for anchor in ['.got', '.got.plt', '.plt', '.iplt', '.rela.dyn',
                       '.rela.plt', '.comment', '.symtab', '.bss']:
            for side in ['AFTER', 'BEFORE']:
                self.write('s.ld', f'SECTIONS {{ .foo : {{ *(.foo) }} }} INSERT {side} {anchor};')
                self.link(obj, '-T', 's.ld', lld=True)
                sec = self.sections()
                self.assertIn('.foo', sec)
                if anchor in ['.got', '.plt', '.iplt']:
                    self.assertLess(sec['.text'], sec['.foo'])
                    self.assertLess(sec['.foo'], sec['.data'])
                if anchor == '.got.plt':
                    self.assertLess(sec['.data'], sec['.foo'])
        self.write('s.ld', 'SECTIONS { .foo : { *(.foo) } } INSERT AFTER .got.plt;')
        self.link(obj, '-T', 's.ld', '-z', 'now', lld=True)
        self.assertLess(self.sections()['.foo'], self.sections()['.data'])
        self.write('s.ld', 'SECTIONS { .foo : { *(.foo) } } INSERT AFTER .dynamic;')
        self.assertNotEqual(self.link(obj, '-T', 's.ld', lld=True, ok=False).returncode, 0)

    def test_F1467_all_omagic_loads_rwx(self):
        obj = self.obj('a', '.text\n.globl _start\n_start: ret\n'
                       '.section .rodata,"a"\n.byte 0\n.data\n.quad 1\n')
        self.write('s.ld', 'MEMORY { rom (rx) : ORIGIN = 0x400000, LENGTH = 1M '
                   'ram (rw) : ORIGIN = 0x600000, LENGTH = 1M } SECTIONS { '
                   '.text : { *(.text) } > rom .rodata : { *(.rodata) } > ram '
                   '.data : { *(.data) } > ram }')
        self.link('-N', '-T', 's.ld', obj, lld=True)
        loads = [row for row in self.read('-lW').splitlines() if row.strip().startswith('LOAD')]
        self.assertGreaterEqual(len(loads), 2)
        self.assertTrue(all('RWE' in row for row in loads), loads)

    def test_F1468_constraint_dropped_relro_dot(self):
        obj = self.obj('a', '.text\n.globl _start\n_start: .space 0x123, 0x90\n'
                       '.section .fini_array,"aw",@fini_array\n.quad 1\n.data\n.quad 2\n'
                       '.section .tdata,"awT",@progbits\n.long 3\n'
                       '.section .tbss,"awT",@nobits\n.zero 4\n')
        self.write('s.ld', 'SECTIONS { . = 0x400000; .text : { *(.text) } '
                   '.x : ONLY_IF_RO { *(.nothing) } '
                   '. = DATA_SEGMENT_ALIGN(0x1000,0x1000); '
                   '.x : ONLY_IF_RW { *(.nothing) } . = ALIGN(256); sym = .; '
                   '.tdata : { *(.tdata) } .tbss : { *(.tbss) } '
                   '.fini_array : { *(.fini_array) } . = DATA_SEGMENT_RELRO_END(0,.); '
                   '.data : { *(.data) } .bss : { *(.bss) } . = DATA_SEGMENT_END(.); }')
        self.link('-T', 's.ld', obj)
        sym = int(re.search(r'([0-9a-f]+)\s+\w\s+sym\b', self.run_tool('nm', 'image').stdout)[1], 16)
        self.assertEqual(self.sections()['.tdata'], sym)
        self.assertEqual(sym, 0x401000)

    def test_F1469_partial_sframe_none_fdes(self):
        template = ('template<int N> __attribute__((noinline)) int tf(int x) { '
                    'int a[N+4]; for(int i=0;i<N+4;i++) a[i]=x+i; return a[x&3]; }\n')
        for name, body in [('c1', 'int u1(int x){return tf<1>(x)+tf<2>(x);}'),
                           ('c2', 'int u2(int x){return tf<2>(x)+tf<3>(x);} '
                            'extern "C" void _start(){u2(1); for(;;);}')] :
            self.write(name + '.cc', template + body)
            self.run_tool('g++', '-O1', '-fno-stack-protector', '-fno-exceptions',
                          '-fno-omit-frame-pointer', '-Wa,--gsframe', '-c', name + '.cc')
        self.run_tool(BINARY, '-r', 'c1.o', 'c2.o', '-o', 'partial.o')
        for lld in [False, True]:
            self.link('partial.o', lld=lld)
            text = self.run_tool('objdump', '--sframe=.sframe', 'image').stdout
            pcs = [int(pc, 16) for pc in re.findall(r'pc = (0x[0-9a-f]+)', text)]
            funcs = {int(pc, 16) for pc in re.findall(r'^([0-9a-f]+) [TW] ',
                     self.run_tool('nm', 'image').stdout, re.M)}
            self.assertEqual(len(pcs), 6, text)
            self.assertEqual(pcs, sorted(funcs))
        rows = self.run_tool('readelf', '-SW', 'partial.o').stdout
        offset = int(re.search(r'\.rela\.sframe\s+RELA\s+\S+\s+(\S+)', rows)[1], 16)
        data = bytearray((self.root / 'partial.o').read_bytes())
        # Replace the first live PC32 start relocation with an unsupported ADDR64.
        struct.pack_into('<I', data, offset + 8, 1)
        (self.root / 'malformed.o').write_bytes(data)
        result = self.link('malformed.o', ok=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('cannot merge .sframe', result.stderr)
    def test_F1470_ppc64_dead_merge_debug_tombstone(self):
        for target in ['powerpc64-linux-gnu', 'powerpc64le-linux-gnu']:
            obj = self.obj('p', '.section .rodata.cst16,"aM",@progbits,16\n'
                           'c0: .quad 1,2\nc1: .quad 3,4\nc2: .quad 5,6\n'
                           '.section .data.t,"aw"\n.globl t\nt: .quad c0\n'
                           '.text\n.globl _start\n_start: .quad t\n'
                           '.section .debug_x,"",@progbits\n.quad c2\n', target)
            for lld in [False, True]:
                self.link('--gc-sections', obj, lld=lld)
                self.assertIn('00000000 00000000', self.read('-x', '.debug_x'))
                if lld:
                    self.link('--gc-sections', '-z', 'dead-reloc-in-nonalloc=.debug_x=7', obj, lld=True)
                    expected = '07000000 00000000' if '64le' in target else '00000000 00000007'
                    self.assertIn(expected, self.read('-x', '.debug_x'))


if __name__ == '__main__':
    unittest.main()
