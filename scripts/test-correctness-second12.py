#!/usr/bin/env python3
"""Real ELF regressions for frozen F1624--F1635 scope."""
import argparse
import os
from pathlib import Path
import struct
import subprocess
import tempfile
import unittest
from correctness_elf_support import Elf
p = argparse.ArgumentParser()
p.add_argument('--bald', type=Path, required=True)
a, rest = p.parse_known_args()
BALD = a.bald.resolve()
class SecondDozen(unittest.TestCase):
    def setUp(self):
        t = tempfile.TemporaryDirectory(); self.addCleanup(t.cleanup)
        self.root = Path(t.name)
        for n in ('ld', 'ld.lld'): (self.root / n).symlink_to(BALD)
    def run_cmd(self, argv, ok=True):
        r = subprocess.run(list(map(str, argv)), cwd=self.root, capture_output=True,
                           env={**os.environ, 'BALD_CACHE':str(self.cache) if getattr(self,'cache',None) else '0'})
        if ok: self.assertEqual(r.returncode, 0, (argv, r.stderr))
        return r
    def obj(self, name, source, triple=None):
        s = self.root / (name + '.s'); s.write_text(source)
        o = s.with_suffix('.o')
        self.run_cmd(['llvm-mc', '-filetype=obj', '-triple='+triple, s, '-o', o] if triple else ['as', s, '-o', o])
        return o
    def link(self, inputs, flags=(), flavor='ld', ok=True):
        out = self.root / 'out'
        if not getattr(self,'keep_output',False): out.unlink(missing_ok=True)
        r = self.run_cmd([self.root/flavor, *flags, *inputs, '-o', out], ok)
        return Elf(out) if r.returncode == 0 else r
    def test_f1624(self):
        o = self.obj('dead', '.text\n.globl _start\n_start: ret\n.section .text.dead,"ax"\ndead: ret\n.section .debug_loc,""\n.quad dead,dead+1\n.section .debug_ranges,""\n.quad dead,dead+1\n')
        for flavor, val in [('ld',0), ('ld.lld',1)]:
            e = self.link([o], ['--gc-sections'], flavor)
            self.assertEqual(e.section_bytes(e.sections['.debug_loc']), struct.pack('<QQ',val,val))
            self.assertEqual(e.section_bytes(e.sections['.debug_ranges']), struct.pack('<QQ',1,1))
    def test_f1624_retained_output_edits(self):
        for flavor, value in [('ld',0),('ld.lld',1)]:
            self.cache = self.root/(flavor+'.cache'); self.keep_output = True
            for code in (7,11):
                o = self.obj('edited', '.text\n.globl _start\n_start: mov $'+str(code)+',%eax\nret\n.section .text.dead,"ax"\ndead: ret\n.section .debug_loc,""\n.quad dead,dead+1\n')
                e = self.link([o],['--gc-sections','--incremental'],flavor)
                data = e.section_bytes(e.sections['.debug_loc'])
                self.assertEqual(data[:16],struct.pack('<QQ',value,value))
            self.cache = None; self.keep_output = False
            fresh = self.link([o],['--gc-sections','--incremental'],flavor)
            self.assertEqual(fresh.section_bytes(fresh.sections['.debug_loc'])[:16],data[:16])
    def test_f1625(self):
        o = self.obj('tls', '.globl tv\n.section .tbss,"awT",@nobits\n.zero 8\ntv: .zero 8\n.text\n.globl _start\n_start: ret\n')
        self.run_cmd(['ld', o, '-o', self.root/'donor'])
        u = self.obj('use', '.text\n.globl _start\n_start: mov %fs:tv@tpoff,%rax\nret\n')
        r = self.link([u], ['-R', self.root/'donor'], ok=False)
        self.assertNotIsInstance(r, Elf)
        self.assertIn(b'tv', r.stderr)
        self.assertFalse((self.root/'out').exists())
    def test_f1626(self):
        o = self.obj('init', '.text\n.globl _start\n_start: ret\n' + ''.join('.section '+n+',"aw",@init_array\n.quad '+str(v)+'\n' for n,v in [('.init_array.00200',200),('.init_array.-5',99),('.init_array.00300',300)]))
        e = self.link([o]); self.assertEqual(struct.unpack('<QQQ',e.section_bytes(e.sections['.init_array'])),(99,200,300))
        o = self.obj('overflow', '.text\n.globl _start\n_start: ret\n.section .init_array.5,"aw",@init_array\n.quad 5\n.section .init_array.4294967295,"aw",@init_array\n.quad 99\n')
        e = self.link([o]); self.assertEqual(struct.unpack('<QQ',e.section_bytes(e.sections['.init_array'])),(99,5))
        o = self.obj('plus', '.text\n.globl _start\n_start: ret\n.section .init_array.3,"aw",@init_array\n.quad 3\n.section .init_array.+5,"aw",@init_array\n.quad 99\n')
        e = self.link([o]); self.assertEqual(struct.unpack('<QQ',e.section_bytes(e.sections['.init_array'])),(99,3))
    def test_f1627(self):
        for n in ['.note.foo','.init.x','.got.x','.comment.x','.data1.x']:
            o = self.obj('orphan', '.text\n.globl _start\n_start: ret\n.section '+n+',"a"\n.byte 1\n')
            self.assertNotIsInstance(self.link([o], ['--orphan-handling=error'],ok=False), Elf, n)
            e = self.link([o], ['--orphan-handling=discard']); self.assertNotIn(n,e.sections)
    def test_f1633_f1634_f1635(self):
        for small in (False, True):
            o = self.obj('rv', '.text\n.globl _start\n_start: ret\n.data\n.space 0x3000\nx: .word 1\n' + ('.section .sdata,"aw"\n.word 2\n' if small else '') + '.section .sbss,"aw",@nobits\nsb: .space 8\n.bss\nbb: .space 16\n.globl __global_pointer$,__bss_start,_end\n', 'riscv64-unknown-linux-gnu')
            for flavor in ('ld','ld.lld'):
                e = self.link([o], flavor=flavor); sy = e.symbols()
                if flavor == 'ld':
                    self.assertEqual(sy['__bss_start'][0], sy['sb'][0])
                    data = e.sections['.data'][3]
                    sdata = e.sections['.sdata'][3] if small else e.sections['.sbss'][3]
                    end = sy['_end'][0]
                    expected = min(sdata+0x800,max(data+0x800,end-0x800))
                else:
                    expected = (e.sections['.sdata'][3] if small else min(p[3] for p in e.segments if p[0]==1))+0x800
                self.assertEqual(sy['__global_pointer$'][0], expected, (flavor,small))
    def test_f1628(self):
        for aug in ('eh', 'zRX'):
            o = self.obj('eh', '.text\n.globl _start\n_start: ret\n.section .eh_frame,"a",@progbits\n.long end-begin\nbegin: .long 0\n.byte 1\n.asciz "'+aug+'"\n.byte 1,0x78,16,1,0x1b\n.balign 8\nend:\n')
            for flags in ([], ['--eh-frame-hdr'], ['--eh-frame-hdr','--gc-sections']):
                e = self.link([o],flags)
                original = Elf(o)
                self.assertEqual(e.section_bytes(e.sections['.eh_frame'])[:original.sections['.eh_frame'][5]], original.section_bytes(original.sections['.eh_frame']))
                if flags:
                    self.assertEqual(e.section_bytes(e.sections['.eh_frame_hdr'])[:4],bytes([1,0x1b,0xff,0xff]))
    def test_f1628_opaque_relocations(self):
        o = self.obj('opaque', '.text\n.globl _start\n_start: ret\n.section .eh_frame,"a",@progbits\n.long end-begin\nbegin: .long 0\n.byte 1\n.asciz "eh"\n.byte 1,0x78,16,1,0x1b\n.balign 8\nend:\n.globl slots\nslots: .quad 0,0\n.reloc slots+8,R_X86_64_64,_start+7\n.reloc slots,R_X86_64_64,_start\n')
        e = self.link([o],['--eh-frame-hdr'])
        sy = e.symbols()
        self.assertEqual(e.bytes_at(sy['slots'][0],16),struct.pack('<QQ',sy['_start'][0],sy['_start'][0]+7))
    def test_f1629(self):
        term = self.obj('term', '.section .eh_frame,"a",@unwind\n.long 0\n')
        live = self.obj('live', '.text\n.globl _start\n_start: .cfi_startproc\nret\n.cfi_endproc\n')
        e = self.link([term,live],['-r'])
        self.assertNotEqual(e.section_bytes(e.sections['.eh_frame'])[:4],bytes(4))
        self.run_cmd(['ld', '-r',term,live,'-o',self.root/'reference'])
        r = Elf(self.root/'reference')
        self.assertGreater(len(e.section_bytes(e.sections['.eh_frame'])), 8)
        self.assertNotEqual(r.section_bytes(r.sections['.eh_frame'])[:4], bytes(4))
    def test_f1629_runtime(self):
        term = self.obj('terminator', '.section .eh_frame,"a",@unwind\n.long 0\n')
        src = self.root/'throw.cpp'; src.write_text('#include <stdexcept>\nvoid thrower(int x){if(x) throw std::runtime_error("x");}\n')
        main = self.root/'main.cpp'; main.write_text('#include <exception>\nvoid thrower(int); int main(){try{thrower(1);}catch(std::exception&){return 0;}return 9;}\n')
        self.run_cmd(['g++','-O2','-c',src,'-o','throw.o'])
        self.link([term,self.root/'throw.o'],['-r'])
        self.run_cmd(['g++',main,self.root/'out','-o','program'])
        self.run_cmd([self.root/'program'])
    def test_f1630(self):
        o = self.obj('order', '.section .data.x,"aw",@progbits\n.quad 0\n.section .rodata.y,"a",@progbits\n.quad 0\n.text\n.globl _start\n_start: ret\n.section .meta,"ao",@progbits,.data.x\n.byte 1\n.section .meta,"ao",@progbits,.rodata.y\n.byte 2\n.section .meta,"ao",@progbits,.text\n.byte 3\n')
        e = self.link([o])
        self.assertEqual(e.section_bytes(e.sections['.meta']),bytes([3,2,1]))
        script = self.root/'script'; script.write_text('SECTIONS { .text 0x400000 : { *(.text) } .data 0x410000 : { *(.data.*) } .rodata 0x420000 : { *(.rodata.*) } .meta : { *(.meta) } }')
        e = self.link([o],['-T',script]); self.assertEqual(e.section_bytes(e.sections['.meta']),bytes([3,1,2]))
    def test_f1631(self):
        targets = [(None,'mov pv@GOTPCREL(%rip),%rax',1,8),
                   ('riscv64-unknown-linux-gnu','.option pic\nla a0,pv',2,3),
                   ('aarch64-unknown-linux-gnu','adrp x0,:got:pv\nldr x0,[x0,:got_lo12:pv]',257,1027)]
        for triple, code, symbolic, relative in targets:
            o = self.obj('protected', '.data\n.globl pv\n.protected pv\n.type pv,@object\n.size pv,4\npv: .long 3\n.quad pv\n.text\n.globl fun\nfun: '+code+'\nret\n',triple)
            for flavor, expected in [('ld',symbolic),('ld.lld',relative)]:
                e = self.link([o],['-shared','--no-relax'],flavor)
                h = e.sections['.rela.dyn']; rel = e.section_bytes(h)
                kinds = [struct.unpack_from('<QQq',rel,i)[1]&0xffffffff for i in range(0,len(rel),24)]
                self.assertIn(expected,kinds, (triple,flavor,kinds))
                self.assertIn(relative,kinds, (triple,flavor,kinds))
    def test_f1632(self):
        o = self.obj('gp', '.text\n.globl _start\n_start: lla gp,__global_pointer$\nret\n', 'riscv64-unknown-linux-gnu')
        dso = self.obj('dso', '.text\n.globl foo\nfoo: ret\n', 'riscv64-unknown-linux-gnu')
        self.link([dso], ['-shared'])
        (self.root/'out').rename(self.root/'libx.so')
        for pie in (True,False):
            e = self.link([o,self.root/'libx.so'],(['-pie'] if pie else [])+['--dynamic-linker=/lib/ld-linux-riscv64-lp64d.so.1'])
            self.assertEqual('__global_pointer$' in e.symbols(dynamic=True),not pie)
if __name__ == '__main__': unittest.main(argv=[__file__,*rest])
