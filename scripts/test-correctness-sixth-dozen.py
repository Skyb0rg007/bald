#!/usr/bin/env python3
"""Frozen F1672--F1683 real-object witnesses (run with --bald PATH)."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from correctness_elf_support import Elf

parser = argparse.ArgumentParser()
parser.add_argument('--bald', type=Path, required=True)
parser.add_argument('--cache', action='store_true', help='repeat links with a shared per-test cache')
args, rest = parser.parse_known_args()
BALD = args.bald.resolve()

class SixthDozen(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        (self.root / 'ld.lld').symlink_to(BALD)
    def run_cmd(self, *argv, ok=True):
        p = subprocess.run(list(map(str, argv)), cwd=self.root, capture_output=True,
                           env={**os.environ, 'BALD_CACHE':str(self.root/'cache') if args.cache else '0'})
        if ok:
            self.assertEqual(p.returncode, 0, p.stderr.decode(errors='replace'))
        return p
    def obj(self, text, name='a', triple=None):
        (self.root / (name+'.s')).write_text(text)
        if triple:
            self.run_cmd('llvm-mc', '-triple='+triple, '-filetype=obj', name+'.s', '-o', name+'.o')
        else:
            self.run_cmd('as', name+'.s', '-o', name+'.o')
        return name+'.o'
    def link(self, *argv, ok=True):
        for _ in range(2 if args.cache and ok else 1):
            result=self.run_cmd(self.root/'ld.lld', *argv, '-o', 'out', ok=ok)
        return result
    def elf(self):
        return Elf(self.root/'out')
    def test_f1672(self):
        self.obj('.globl _start\n_start: ret\n')
        self.link('a.o')
        expected=(self.root/'out').read_bytes()
        for flag in ['--xosegment','--vs-diagnostics','--split-stack-adjust-size=1024']:
            self.link(flag,'a.o')
            self.assertEqual(expected,(self.root/'out').read_bytes())
    def test_f1673(self):
        self.obj('.globl _start\n_start: ret\n')
        self.obj('.section .text.keep,"ax"\n.globl keep_ar\nkeep_ar: ret\n','member')
        self.run_cmd('ar','rcs','lib.a','member.o')
        self.link('--gc-sections','--undefined-glob=keep_*','a.o','lib.a')
        self.assertNotIn('keep_ar',self.elf().symbols())
        self.link('--gc-sections','-u','keep_ar','a.o','lib.a')
        self.assertIn('keep_ar',self.elf().symbols())
    def test_f1674(self):
        self.obj('.globl _start\n_start: ret\n.section .ltext.a,"axl"\n.globl f1\nf1: ret\n.section .ltext.b,"axl"\n.globl f2\nf2: ret\n.section .lrodata.a,"al",@progbits\n.globl r1\nr1: .quad 7\n.section .lrodata.b,"al",@progbits\n.globl r2\nr2: .quad 7\n.data\n.quad f1,f2,r1,r2\n')
        self.link('--icf=all','--ignore-data-address-equality','a.o')
        e=self.elf()
        pointers=struct.unpack('<QQQQ',e.section_bytes(e.sections['.data']))
        self.assertGreater(pointers[0],0)
        self.assertGreater(pointers[2],0)
        self.assertEqual(pointers[0],pointers[1])
        self.assertEqual(pointers[2],pointers[3])
    def test_f1675(self):
        self.obj('.globl f\nf: mov gv@GOTPCREL(%rip),%rax\nret\n.data\n.globl gv\ngv: .quad 1\n.quad gv\n.quad gv+8\n.quad f\n')
        self.link('-shared','--apply-dynamic-relocs','a.o')
        e=self.elf()
        self.assertEqual(e.section_bytes(e.sections['.data']),struct.pack('<QQQQ',1,0,8,0))
        self.assertEqual(e.section_bytes(e.sections['.got']),bytes(8))
        self.link('-shared','--no-apply-dynamic-relocs','a.o')
        e=self.elf()
        self.assertEqual(e.section_bytes(e.sections['.data']),struct.pack('<QQQQ',1,0,0,0))
        self.link('-shared','-Bsymbolic','--apply-dynamic-relocs','a.o')
        e=self.elf(); s=e.symbols()
        self.assertEqual(e.section_bytes(e.sections['.data']),struct.pack('<QQQQ',1,s['gv'][0],s['gv'][0]+8,s['f'][0]))
        self.obj('.section .rodata.cst8,\"aM\",@progbits,8\n.globl mg\nmg: .quad 1,2\n.data\n.quad mg+8\n','merged')
        self.link('-shared','--apply-dynamic-relocs','a.o','merged.o')
        e=self.elf()
        self.assertEqual(e.section_bytes(e.sections['.data'])[-8:],struct.pack('<Q',8))
        self.obj('.data\n.quad gv-8\n','negative')
        self.link('-shared','--apply-dynamic-relocs','a.o','negative.o')
        e=self.elf()
        self.assertEqual(e.section_bytes(e.sections['.data'])[-8:],struct.pack('<q',-8))
        mixed='.text\n.globl f\nf:\n'+''.join(f'mov m{i}@GOTPCREL(%rip),%rax\n' for i in range(64))+'mov pin@GOTPCREL(%rip),%rax\nret\n.data\n'
        mixed+=''.join(f'.globl m{i}\nm{i}: .quad {i}\n' for i in range(64))
        mixed+='.globl pin\n.protected pin\npin: .quad 7\n'
        self.obj(mixed,'mixed')
        self.link('-shared','--no-relax','--apply-dynamic-relocs','mixed.o')
        e=self.elf(); got=e.section_bytes(e.sections['.got'])
        words=struct.unpack('<'+'Q'*(len(got)//8),got)
        self.assertEqual(sorted(words),[0]*64+[e.symbols()['pin'][0]])

    def test_f1676(self):
        self.obj('.globl foo\nfoo: ret\n')
        for spelling,value in [('0b101',5),('0B101',5),('0o17',15),('0x17',23),('017',15)]:
            self.link('-e',spelling,'a.o')
            self.assertEqual(self.elf().entry,value)
    def test_f1677(self):
        self.obj('.globl _start\n.section .text._start,"ax"\n_start: ret\n'+''.join(f'.section .text.{n},"ax"\n{n}: .zero {i*10}\n' for i,n in enumerate('abcde',1)))
        (self.root/'cg').write_text('a b 100\nd b 300\nc a 50\ne a 500\n_start d 1000\n')
        self.link('--call-graph-ordering-file=cg','a.o')
        syms=self.elf().symbols()
        self.assertEqual(sorted(['_start',*'abcde'],key=lambda n:syms[n][0]),['_start','d','b','e','a','c'])
    def test_f1678(self):
        self.obj('.globl _start\n_start: ret\n')
        for flag in ['-pie','-shared']:
            self.link('--oformat=binary',flag,'a.o')
            self.assertTrue((self.root/'out').stat().st_size)
    def test_f1679(self):
        self.obj('.globl _start\n_start: ret\n')
        self.link('-z','nosectionheader','--gdb-index','a.o')
        for flag in ['-r','--emit-relocs']:
            self.assertNotEqual(self.link('-z','nosectionheader',flag,'a.o',ok=False).returncode,0)
    def test_f1680(self):
        self.obj('.globl _start\n_start: ret\n')
        self.link('-pie','-Bsymbolic','a.o')
        p=self.run_cmd('readelf','-d','out')
        self.assertIn(b'SYMBOLIC',p.stdout)
    def test_f1681(self):
        self.obj('.globl _start\n_start: ret\n')
        self.link('-r','-u','nosuch','a.o')
        self.assertNotIn('nosuch',self.elf().symbols())
        self.obj('.quad nosuch\n', 'ref')
        self.link('-r','-u','nosuch','a.o','ref.o')
        self.assertIn('nosuch',self.elf().symbols())
    def test_f1682(self):
        self.obj('.syntax unified\n.thumb\n.globl _start\n.type _start,%function\n.thumb_func\n_start:\n cmp r0,#0\n beq.w wk\n b.w wk\n bx lr\n.weak wk\n',triple='thumbv7a-linux-gnueabihf')
        self.link('a.o')
        e=self.elf(); text=e.section_bytes(e.sections['.text'])
        self.assertEqual(text[2:10],bytes.fromhex('00f0008000f000b8'))
    def test_f1683(self):
        for branch in ['bne wk','bl wk\naddi 3,3,1','b wk']:
            self.obj('.abiversion 2\n.text\n.globl _start\n.type _start,@function\n_start:\n0: addis 2,12,.TOC.-0b@ha\naddi 2,2,.TOC.-0b@l\n.localentry _start,.-0b\ncmpdi 3,0\n'+branch+'\nblr\n.weak wk\n',triple='powerpc64le-linux-gnu')
            for flags in [[], ['-static'], ['-pie']]:
                self.link(*flags,'a.o')

if __name__=='__main__':
    unittest.main(argv=[__file__,*rest])
