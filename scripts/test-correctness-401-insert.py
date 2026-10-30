#!/usr/bin/env python3
"""INSERT VMAs, LMAs, MEMORY cursors and dependent builtin reflow."""
import struct
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit,elf

class Insert(Audit):
    def fixture(self,flags='aw',align=3):
        return self.obj('insert','.globl _start,marker,after\n_start: mov marker(%rip),%edi\nmov $60,%eax\nsyscall\n.data\n.quad 1\n.section .custom,"'+flags+'"\nmarker: .long 42\n.bss\n.p2align '+str(align)+'\nafter: .zero 8\n')

    def link_script(self,obj,text,flavor,reference):
        script=self.root/'insert.ld'
        script.write_text(text)
        result,image=self.link(flavor,[obj],['-T',script],reference=reference)
        self.assertEqual(result.returncode,0,(flavor,reference,result.stderr))
        parsed=elf(image)
        custom=parsed['sections']['.custom'][0]
        self.assertEqual(parsed['sections']['.custom'][1][:4],struct.pack('<I',42))
        loads=[p for p in parsed['programs'] if p[0]==1 and p[3]<=custom[3]<p[3]+p[5]]
        self.assertEqual(len(loads),1,loads)
        lma=loads[0][4]+custom[3]-loads[0][3]
        return image,parsed,custom,lma

    def test_f1018_explicit_vma_reflows_following_default_sections(self):
        obj=self.fixture()
        text='SECTIONS { .custom 0x600000 : { *(.custom) } ASSERT(ADDR(.bss) >= 0x600004, "following BSS") } INSERT AFTER .data;'
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                image,parsed,custom,lma=self.link_script(obj,text,flavor,reference)
                self.assertEqual(custom[3],0x600000)
                self.assertEqual(lma,0x600000)
                self.assertGreaterEqual(parsed['sections']['.bss'][0][3],0x600004)
                self.assertEqual(self.tool([image]).returncode,42)

    def test_f1018_explicit_at_preserves_virtual_cursor(self):
        for bss_align in (3, 12):
            obj=self.fixture(align=bss_align)
            for load in (0x900000, 0x910000):
                text=f'SECTIONS {{ .custom : AT({load:#x}) {{ *(.custom) }} }} INSERT AFTER .data;'
                for flavor in ['bald','ld.lld']:
                    expected=None
                    for reference in [True,False]:
                        with self.subTest(bss_align=bss_align, load=load, flavor=flavor, reference=reference):
                            image,parsed,custom,lma=self.link_script(obj,text,flavor,reference)
                            self.assertEqual(lma,load)
                            gap=custom[3]-(parsed['sections']['.data'][0][3]+parsed['sections']['.data'][0][5])
                            if reference:expected=gap
                            else:self.assertEqual(gap,expected,(flavor,custom,parsed['sections']['.data'][0]))
                            self.assertEqual(self.tool([image]).returncode,42)

    def test_f1018_named_vma_and_load_regions_are_enforced(self):
        obj=self.fixture(align=12)
        text='MEMORY { BASE (rwx) : ORIGIN = 0x400000, LENGTH = 0x1000000 RAM (w) : ORIGIN = 0x600000, LENGTH = 0x10000 ROM : ORIGIN = 0x900000, LENGTH = 0x10000 } SECTIONS { .custom : { *(.custom) } > RAM AT> ROM } INSERT AFTER .data;'
        for flavor in ['bald','ld.lld']:
            expected=None
            for reference in [True,False]:
                image,parsed,custom,lma=self.link_script(obj,text,flavor,reference)
                self.assertEqual(custom[3],0x600000)
                self.assertEqual(lma,0x900000)
                geometry=[parsed['sections'][name][0][3] for name in ['.text','.data','.bss']]
                if reference:expected=geometry
                else:self.assertEqual(geometry,expected,(flavor,geometry,expected))
                self.assertEqual(self.tool([image]).returncode,42,(flavor,reference))
        script=self.root/'overflow.ld'
        script.write_text(text.replace('LENGTH = 0x10000 ROM','LENGTH = 1 ROM'))
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                result,_=self.link(flavor,[obj],['-T',script],reference=reference)
                self.assertNotEqual(result.returncode,0,(flavor,reference))

    def test_f1018_address_and_at_expressions_use_final_headers_and_sizes(self):
        obj=self.fixture()
        pointers=self.obj('pointer','.data\n.quad finish\n')
        script=self.root/'headers.ld'
        script.write_text('SECTIONS { .custom 0x600000 + SIZEOF_HEADERS : AT(0x900000 + SIZEOF_HEADERS) { *(.custom) . = ALIGN(16); finish = .; } } INSERT AFTER .data;')
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                result,image=self.link(flavor,[obj,pointers],['-T',script],reference=reference)
                self.assertEqual(result.returncode,0,(flavor,reference,result.stderr))
                parsed=elf(image)
                headers=64+len(parsed['programs'])*56
                custom=parsed['sections']['.custom'][0]
                self.assertEqual(custom[3],0x600000+headers)
                self.assertEqual((custom[3]+custom[5])%16,0)
                pointer=struct.unpack('<2Q',parsed['sections']['.data'][1])[1]
                self.assertEqual(pointer,custom[3]+custom[5])
                self.assertEqual(self.tool([image]).returncode,42)

    def test_f1018_forward_relative_address_and_lma_replay(self):
        obj=self.fixture()
        text='SECTIONS { .custom ADDR(.data) + 0x20000 : AT(ADDR(.custom) + 0x100000) { *(.custom) } } INSERT AFTER .data;'
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                image,parsed,custom,lma=self.link_script(obj,text,flavor,reference)
                self.assertEqual(custom[3],parsed['sections']['.data'][0][3]+0x20000)
                self.assertEqual(lma,custom[3]+0x100000)
                self.assertEqual(self.tool([image]).returncode,42)

    def test_f1018_consecutive_load_regions_keep_one_offset(self):
        obj=self.fixture()
        second=self.obj('second','.section .custom2,"aw"\n.long 99\n')
        script=self.root/'consecutive.ld'
        script.write_text('MEMORY { BASE (rwx) : ORIGIN = 0x400000, LENGTH = 0x100000 RAM : ORIGIN = 0x600000, LENGTH = 0x10000 ROM : ORIGIN = 0x900000, LENGTH = 0x10000 } SECTIONS { .custom : { *(.custom) } >RAM AT>ROM .custom2 : { *(.custom2) } >RAM AT>ROM } INSERT AFTER .data;')
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                result,image=self.link(flavor,[obj,second],['-T',script],reference=reference)
                self.assertEqual(result.returncode,0,(flavor,reference,result.stderr))
                parsed=elf(image)
                for name,delta in [('.custom',0),('.custom2',4)]:
                    section=parsed['sections'][name][0]
                    self.assertEqual(section[3],0x600000+delta)
                    loads=[p for p in parsed['programs'] if p[0]==1 and p[3]<=section[3]<p[3]+p[5]]
                    self.assertEqual(len(loads),1)
                    self.assertEqual(loads[0][4]+section[3]-loads[0][3],0x900000+delta)

    def test_f1018_dynamic_runtime_keeps_backend_tables_and_relro(self):
        from reference_lld import reference_lld_dir
        source=self.root/'dynamic.c'
        source.write_text('__attribute__((section(".custom"))) int marker = 42; int main(void) { return marker != 42; }')
        obj=self.root/'dynamic.o'
        self.checked(['cc','-fPIE','-c',source,'-o',obj])
        script=self.root/'dynamic.ld'
        script.write_text('SECTIONS { .custom 0x600000 : AT(0x900000) { *(.custom) } } INSERT AFTER .data;')
        (self.root/'ld').symlink_to(self.binary)
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                compiler=['cc'] if flavor=='bald' else ['clang','-fuse-ld=lld']
                if not reference: compiler += ['-B'+str(self.root),'-Wl,--no-fork,--threads=1']
                elif flavor=='ld.lld': compiler += ['-B'+str(reference_lld_dir())]
                image=self.root/'dynamic'
                self.checked([*compiler,'-pie',obj,'-Wl,-T,'+str(script),'-o',image])
                self.assertEqual(self.tool([image]).returncode,0,(flavor,reference))
                parsed=elf(image)
                self.assertEqual(parsed['sections']['.custom'][0][3],0x600000)
                self.assertTrue(any(p[0]==0x6474e552 for p in parsed['programs']))

if __name__=='__main__':
    Insert.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
