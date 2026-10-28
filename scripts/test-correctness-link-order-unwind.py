#!/usr/bin/env python3
"""Mixed link-order payloads and script-created ARM unwind coverage gaps."""
from pathlib import Path
import os
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf
from reference_lld import reference_lld
BINARY = Path(sys.argv.pop(1)).resolve()

class Ordering(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='bald-link-order-unwind-')
        self.root = Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
    def run_cmd(self, args):
        r = subprocess.run(list(map(str, args)), cwd=self.root, capture_output=True, text=True,
                           timeout=60, env=dict(os.environ, BALD_CACHE='0'))
        self.assertEqual(r.returncode, 0, r.stderr)
        return r
    def test_mixed_link_order_personalities(self):
        source = '.section .text0,"ax"\ntext0:ret\n.section .text1,"ax"\ntext1:ret\n'
        for n, flags, target in [(0,'ao','text0'), (1,'ao','text1'), (3,'a',None), (4,'ao','0'), (2,'ao','text0')]:
            source += f'.section .linkorder,"{flags}",@progbits'+(f',{target}' if target else '')+f',unique,{n}\n.long {n}\n'
        (self.root/'a.s').write_text(source)
        self.run_cmd(['as','a.s','-o','a.o'])
        for scripted in [False, True]:
            (self.root/'s.lds').write_text('SECTIONS { .text : { *(.text1) *(.text0) } .linkorder : { *(.linkorder) } }')
            for lld in [False,True]:
                expected = ([1,0,2] if scripted else [0,2,1])
                expected = expected+[3,4] if lld else [3,4]+expected
                for driver in [[BINARY,*(['-flavor','gnu'] if lld else [])],
                               [reference_lld('ld.lld') if lld else 'ld']]:
                    with self.subTest(scripted=scripted, driver=str(driver)):
                        self.run_cmd([*driver,'-e','0',*(['-T','s.lds'] if scripted else []),'a.o','-o','out'])
                        elf = Elf(self.root/'out')
                        data = elf.section_bytes(elf.sections['.linkorder'])
                        self.assertEqual(list(struct.unpack('<5I',data)),expected)

    def test_script_patterns_keep_separate_ordering_domains(self):
        source = ('.section .text0,"ax"\ntext0:ret\n.section .text1,"ax"\ntext1:ret\n'
                  '.section .rodata.0,"ao",@progbits,text0\n.long 0\n'
                  '.section .rodata.1,"ao",@progbits,text1\n.long 1\n'
                  '.section .rodata,"a"\n.long 3\n')
        (self.root/'a.s').write_text(source)
        self.run_cmd(['as','a.s','-o','a.o'])
        for separate in [False,True]:
            body = '*(.rodata.*) *(.rodata)' if separate else '*(.rodata .rodata.*)'
            (self.root/'s.lds').write_text('SECTIONS { .text : { *(.text1) *(.text0) } .rodata : { '+body+' } }')
            for lld in [False,True]:
                expected = [1,0,3] if lld or separate else [3,1,0]
                for driver in [[BINARY,*(['-flavor','gnu'] if lld else [])],
                               [reference_lld('ld.lld') if lld else 'ld']]:
                    with self.subTest(separate=separate,driver=str(driver)):
                        self.run_cmd([*driver,'-e','0','-T','s.lds','a.o','-o','out'])
                        elf=Elf(self.root/'out')
                        self.assertEqual(list(struct.unpack('<3I',elf.section_bytes(elf.sections['.rodata']))),expected)

    def arm(self, source):
        (self.root/'a.s').write_text('.syntax unified\n.cpu cortex-a9\n.arm\n'+source)
        self.run_cmd(['clang','-target','armv7-linux-gnueabihf','-c','a.s','-o','a.o'])
    def unwind(self):
        elf = Elf(self.root/'out'); section = elf.sections['.ARM.exidx']
        data = elf.section_bytes(section); result=[]
        for offset in range(0,len(data),8):
            word, unwind = struct.unpack_from('<II',data,offset)
            delta = (word & 0x7fffffff) - (0x80000000 if word & 0x40000000 else 0)
            result.append((section[3]+offset+delta, unwind))
        return elf,result
    def test_script_input_order_reserves_interior_unwind_gaps(self):
        self.arm('.text\n.global _start\n_start: bl b1\n'
                 '.section .before,"ax"\nb1: .fnstart\n.save {r4,lr}\nbx lr\n.fnend\n'
                 '.section .after,"ax"\n.global __aeabi_unwind_cpp_pr0\n'
                 '__aeabi_unwind_cpp_pr0: .fnstart\n.save {r4,lr}\nbx lr\n.fnend\n')
        for order in ['*(.before) *(.text) *(.after)', '*(.after) *(.text) *(.before)']:
            (self.root/'s.lds').write_text('SECTIONS { . = 0x8000; .text : { '+order+' } .ARM.exidx : { *(.ARM.exidx*) } }')
            for driver in [[BINARY], [BINARY,'-flavor','gnu'], [reference_lld('ld.lld')]]:
                with self.subTest(order=order,driver=str(driver)):
                    self.run_cmd([*driver,'-T','s.lds','a.o','-o','out'])
                    elf, entries = self.unwind(); start=elf.symbols()['_start'][0]
                    self.assertIn((start,1), entries)
                    self.assertEqual([a for a,_ in entries],sorted(set(a for a,_ in entries)))
                    self.assertEqual(entries[-1], (elf.sections['.text'][3]+elf.sections['.text'][5],1))

    def test_lld_omits_unreachable_coverage_and_replays_table_bounds(self):
        self.arm('.text\n.global _start\n.type _start,%function\n_start:\n'
                 '.fnstart\n.save {r4,lr}\npush {r4,lr}\npop {r4,pc}\n.fnend\n'
                 '.global __aeabi_unwind_cpp_pr0\n.set __aeabi_unwind_cpp_pr0,0\n'
                 '.section .vectors,"ax"\nvecs:bx lr\n.section .data.after,"aw"\n.word 7\n')
        for explicit in [False,True]:
            middle = ('.ARM.exidx : { __begin = .; *(.ARM.exidx*) __end = .; } '
                      '.after : { *(.data.after) } ') if explicit else ''
            (self.root/'s.lds').write_text('SECTIONS { . = 0x80000000; .text : { *(.text) } '+middle+
                                           '.vectors 0xffff0000 : { *(.vectors) } }')
            for driver in [[BINARY,'-flavor','gnu'], [reference_lld('ld.lld')]]:
                with self.subTest(explicit=explicit,driver=str(driver)):
                    self.run_cmd([*driver,'-T','s.lds','a.o','-o','out'])
                    elf, entries = self.unwind(); text = elf.sections['.text']
                    self.assertEqual(entries, [(text[3],0x80a8b0b0),(text[3]+text[5],1)])
                    self.assertEqual(elf.sections['.ARM.exidx'][5],16)
                    if explicit:
                        syms=elf.symbols()
                        self.assertEqual(syms['__end'][0]-syms['__begin'][0],16)
                        self.assertEqual(elf.sections['.after'][3],syms['__end'][0])

if __name__=='__main__': unittest.main()
