#!/usr/bin/env python3
"""Frozen oldest50 script/layout regressions, GNU ld and pinned LLD controls."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf

REFERENCE_ONLY='--reference-only' in sys.argv
if REFERENCE_ONLY:sys.argv.remove('--reference-only')
Audit.binary=Path(sys.argv.pop(1)).resolve()

class Layout(Audit):
    def script(self,text,name='layout.ld'):
        p=self.root/name;p.write_text(text);return p

    def good(self,flavor,objects,flags=(),reference=False,output='out'):
        result,path=self.link(flavor,objects,flags,reference=reference,output=output)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        return path

    def both(self):
        return [True] if REFERENCE_ONLY else [True,False]

    def facts(self,path,names):
        image=elf(path)
        return {name:(image['sections'][name][0][1:4],image['sections'][name][0][5],image['sections'][name][0][8],image['sections'][name][1])
                for name in names if name in image['sections']}

    def replay(self,flavor,objects,flags):
        if REFERENCE_ONLY:return
        self.compare(flavor,objects,flags)
        _,stats=self.compare(flavor,objects,flags)
        self.assertIn('null-link:',stats)

    def basic(self,bits=64):
        return self.obj('base'+str(bits),'.globl _start\n.text\n_start: ret\n.section .text.a,"ax"\n.byte 1,2,3\n.section .rodata,"a"\n.byte 7\n.data\n.globl d\nd: .'+('quad'if bits==64 else'long')+' d\n.bss\n.zero 16\n',
                        'x86_64-linux-gnu'if bits==64 else'i386-linux-gnu')

    def test_f541_lld_raw_default_layout_and_format_script(self):
        obj=self.basic()
        for script in [None,self.script('OUTPUT_FORMAT(binary)')]:
            flags=['--oformat=binary'] if script is None else ['-T',script]
            reference=self.good('ld.lld',[obj],flags,True,output='ref').read_bytes()
            self.assertLess(len(reference),64)
            if not REFERENCE_ONLY:
                self.assertEqual(self.good('ld.lld',[obj],flags).read_bytes(),reference)
                self.replay('ld.lld',[obj],flags)
        # GNU deliberately retains its paged raw layout.
        for reference in self.both():
            path=self.good('bald',[obj],['--oformat=binary'],reference)
            self.assertGreater(len(path.read_bytes()),0x1000)

    def test_f1069_raw_after_noload_uses_section_vma(self):
        for bits in [32,64]:
            obj=self.basic(bits)
            script=self.script('SECTIONS { .text 0x1000 : { *(.text) *(.text.a) *(.rodata) } .bss (NOLOAD) : { *(.bss) } .data : { *(.data) } }')
            flags=['--oformat=binary','-T',script]+(['-m','elf_i386']if bits==32 else[])
            for flavor in ['bald','ld.lld']:
                reference=self.good(flavor,[obj],flags,True,output='ref').read_bytes()
                if not REFERENCE_ONLY:
                    self.assertEqual(self.good(flavor,[obj],flags).read_bytes(),reference)
                    self.replay(flavor,[obj],flags)

    def test_f1070_raw_lld_ignores_at_while_gnu_keeps_it(self):
        for bits in [32,64]:
            obj=self.basic(bits)
            script=self.script('SECTIONS { .text 0x1000 : { *(.text) *(.text.a) . = ALIGN(8); } =0x9090 .data 0x1100 : AT(0x1010) { *(.data) } .rodata : { *(.rodata) } }')
            flags=['--oformat=binary','-T',script]+(['-m','elf_i386']if bits==32 else[])
            expected={flavor:self.good(flavor,[obj],flags,True,output='ref').read_bytes()for flavor in ['bald','ld.lld']}
            self.assertNotEqual(expected['bald'],expected['ld.lld'])
            for flavor in ['bald','ld.lld']:
                if not REFERENCE_ONLY:
                    self.assertEqual(self.good(flavor,[obj],flags).read_bytes(),expected[flavor])
                    self.replay(flavor,[obj],flags)

    def test_f1046_elf32_wrapping_addresses_and_real_overflow(self):
        obj=self.basic(32)
        phdrs='PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); } '
        body=' { *(.text*) *(.rodata) } :code .data : { *(.data) } :data .bss : { *(.bss) } :data }'
        scripts=[(phdrs+'SECTIONS { .text 0xc0000000 : AT(ADDR(.text)-0xc0001000)'+body,['bald','ld.lld']),
                 (phdrs+'SECTIONS { .text 0xc0000000 : AT(0xfffff000)'+body,['bald','ld.lld']),
                 (phdrs+'SECTIONS { . = -0x40000000; .text :'+body,['bald'])]
        for text,flavors in scripts:
            script=self.script(text);flags=['-m','elf_i386','-T',script]
            for flavor in flavors:
                ref=elf(self.good(flavor,[obj],flags,True,output='ref'))
                if not REFERENCE_ONLY:
                    own=elf(self.good(flavor,[obj],flags))
                    self.assertEqual(self.facts(self.root/'out',['.text','.data','.bss']),self.facts(self.root/'ref',['.text','.data','.bss']))
                    self.assertEqual([(p[1],p[3],p[4],p[5],p[6])for p in own['programs']if p[0]==1],[(p[1],p[3],p[4],p[5],p[6])for p in ref['programs']if p[0]==1])
                    self.replay(flavor,[obj],flags)
        # Implicit LLD LOADs intentionally coalesce shared-page permissions in
        # bald. Keep that existing runtime policy, but verify every section's
        # actual physical byte mapping against the oracle, wrapped and literal.
        def mapped(path):
            image=elf(path);result={}
            for name in ['.text','.data']:
                section=image['sections'][name][0];address,size=section[3],section[5]
                load=next(p for p in image['programs']if p[0]==1 and p[3]<=address and address+size<=p[3]+p[5])
                offset=load[2]+address-load[3]
                result[name]=(address,(load[4]+address-load[3])&0xffffffff,image['data'][offset:offset+size])
            return result
        for at in ['ADDR(.text)-0xc0001000','0xfffff000']:
            script=self.script('SECTIONS { .text 0xc0000000 : AT('+at+') { *(.text*) } .data : { *(.data) } }')
            for flavor in ['bald','ld.lld']:
                flags=['-m','elf_i386','-T',script];reference=mapped(self.good(flavor,[obj],flags,True,output='ref'))
                if not REFERENCE_ONLY:self.assertEqual(mapped(self.good(flavor,[obj],flags)),reference)
        overflow=self.script('SECTIONS { .text 0xffffffff : { *(.text*) } }')
        for flavor in ['bald','ld.lld']:
            for reference in self.both():
                result,_=self.link(flavor,[obj],['-m','elf_i386','-T',overflow],reference=reference)
                self.assertNotEqual(result.returncode,0)

    def test_f1073_subalign_raises_gnu_header_but_preserves_lower_natural(self):
        obj=self.obj('align','.globl _start\n.text\n_start: ret\n.section .rodata,"a"\n.byte 7\n.bss\n.p2align 4\n.zero 16\n')
        for align in [1,4,16,256]:
            script=self.script(f'SECTIONS {{ .text 0x1000 : {{ *(.text) }} .rodata : ALIGN(128) {{ *(.rodata) }} .bss : SUBALIGN({align}) {{ *(.bss) }} result = ALIGNOF(.bss); }}')
            for flavor in ['bald','ld.lld']:
                path=self.good(flavor,[obj],['-T',script],True,output='ref');expected=self.facts(path,['.bss']);value=Elf(path).symbols()['result'][0]
                if not REFERENCE_ONLY:
                    path=self.good(flavor,[obj],['-T',script]);self.assertEqual(self.facts(path,['.bss']),expected);self.assertEqual(Elf(path).symbols()['result'][0],value)
                    self.replay(flavor,[obj],['-T',script])

if __name__=='__main__':unittest.main()
