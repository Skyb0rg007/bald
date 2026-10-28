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

    def test_f547_constraints_use_live_inputs_only_in_lld(self):
        obj=self.obj('constraints','.globl _start\n_start: lea ra(%rip),%rax\n.section .r.a,"a"\nra: .byte 4\n.section .w.a,"aw"\n.byte 5\n')
        for constraint in ['RO','RW']:
            script=self.script(f'ENTRY(_start) SECTIONS {{ . = 0x10000; .text : {{ *(.text) }} .x : ONLY_IF_{constraint} {{ *(.r.a) *(.w.a) }} .y : {{ *(.r.a) *(.w.a) }} }}')
            for gc in [False,True]:
                flags=['-T',script]+(['--gc-sections']if gc else[])
                for flavor in ['bald','ld.lld']:
                    path=self.good(flavor,[obj],flags,True,output='ref');expected=self.facts(path,['.x','.y'])
                    self.assertIn('.x'if (constraint=='RO')==(flavor=='ld.lld'and gc)else'.y',expected)
                    if not REFERENCE_ONLY:
                        self.assertEqual(self.facts(self.good(flavor,[obj],flags),['.x','.y']),expected);self.replay(flavor,[obj],flags)

    def test_f620_inputless_sections_inherit_storage_and_permissions(self):
        obj=self.basic()
        for predecessor in ['.text','.data']:
            for body in ['. += 16;','. = ALIGN(256);','symbol = .; . += 16;','BYTE(3); . += 15;']:
                script=self.script(f'SECTIONS {{ . = 0x10000; {predecessor} : {{ *({predecessor}) }} .gap : {{ {body} }} .tail : {{ *(.text.a) *(.rodata) }} }}')
                for flavor in ['bald','ld.lld']:
                    path=self.good(flavor,[obj],['-T',script],True,output='ref');expected=self.facts(path,['.gap'])
                    self.assertIn('.gap',expected)
                    if flavor=='ld.lld':self.assertEqual(expected['.gap'][0][0],1)
                    if not REFERENCE_ONLY:
                        self.assertEqual(self.facts(self.good(flavor,[obj],['-T',script]),['.gap']),expected);self.replay(flavor,[obj],['-T',script])

    def test_f621_empty_references_preserve_alignment_and_load_offset(self):
        obj=self.obj('empty','.globl _start\n.text\n_start: ret\n.data\n.quad 2\n.section .k,"aw"\n.quad 3\n')
        for expr in ['ADDR','LOADADDR','SIZEOF','ALIGNOF',None]:
            script=self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } .e ALIGN(4096) : { *(.none) } .k : { *(.k) } }'+(f' x = {expr}(.e);'if expr else''))
            for flavor in ['bald','ld.lld']:
                path=self.good(flavor,[obj],['-T',script],True,output='ref');expected=self.facts(path,['.e','.k'])
                self.assertEqual('.e'in expected,flavor=='ld.lld'and expr in ['ADDR','LOADADDR'],(flavor,expr))
                if not REFERENCE_ONLY:
                    self.assertEqual(self.facts(self.good(flavor,[obj],['-T',script]),['.e','.k']),expected);self.replay(flavor,[obj],['-T',script])
        script=self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } .e : AT(ADDR(.e)+4096) {} . = ALIGN(4096); .k : { *(.k) } }')
        for flavor in ['bald','ld.lld']:
            ref=elf(self.good(flavor,[obj],['-T',script],True,output='ref'))
            if not REFERENCE_ONLY:
                own=elf(self.good(flavor,[obj],['-T',script]));self.assertEqual(self.facts(self.root/'out',['.e','.k']),self.facts(self.root/'ref',['.e','.k']))
                self.assertEqual([(p[3],p[4])for p in own['programs']if p[0]==1],[(p[3],p[4])for p in ref['programs']if p[0]==1]);self.replay(flavor,[obj],['-T',script])

    def test_f622_replacing_gnu_script_roots_only_kept_constructors(self):
        obj=self.obj('roots','.globl _start\n_start: ret\n.section .text.f,"ax"\nf: ret\n.section .ctors,"aw"\n.quad f\n.section .init,"ax"\ncall f\n.section .myinit,"aw",@init_array\n.quad f\n.section .fini_array,"aw",@fini_array\n.quad f\n.section .preinit_array,"aw",@preinit_array\n.quad f\n')
        names=['.text','.ctors','.init','.myinit','.fini_array','.preinit_array']
        for keep in [False,True]:
            statements=' '.join(f'{name} : {{ '+(('KEEP(*('+name+'))')if keep else'*('+name+')')+' }'for name in names[1:])
            script=self.script('ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text*) } '+statements+' }')
            for flavor in ['bald','ld.lld']:
                flags=['--gc-sections','-T',script];path=self.good(flavor,[obj],flags,True,output='ref');expected=self.facts(path,names)
                self.assertEqual('.ctors'in expected,keep or flavor=='ld.lld')
                if not REFERENCE_ONLY:
                    self.assertEqual(self.facts(self.good(flavor,[obj],flags),names),expected);self.replay(flavor,[obj],flags)

    def test_f624_trailing_discard_does_not_pull_orphans_before_end(self):
        obj=self.obj('trailing','.globl _start\n_start: ret\n.data\n.quad 3\n.section .orw,"aw"\n.quad 1\n.section .dropme,"a"\n.byte 7\n')
        for memory in [False,True]:
            for discard in [False,True]:
                script=self.script(('MEMORY { ram (rwx) : ORIGIN = 0x300000, LENGTH = 1M } 'if memory else'')+'SECTIONS { '+(''if memory else'. = 0x300000; ')+'.out2 : { *(.data) } '+('> ram 'if memory else'')+('/DISCARD/ : { *(.dropme) } 'if discard else'')+'_end = .; PROVIDE(end = .); }')
                for flavor in ['bald','ld.lld']:
                    flags=['-T',script,'-u','end'];path=self.good(flavor,[obj],flags,True,output='ref');expected={n:Elf(path).symbols()[n][0]for n in ['_end','end']}
                    if flavor=='ld.lld'and memory and discard:self.assertEqual(expected['_end'],0x300008)
                    if not REFERENCE_ONLY:
                        path=self.good(flavor,[obj],flags);self.assertEqual({n:Elf(path).symbols()[n][0]for n in expected},expected);self.replay(flavor,[obj],flags)

    def test_f623_f1048_command_line_address_changes_orphan_rank_and_cursor(self):
        obj=self.obj('ordered','.globl _start\n_start: ret\n.section .text.a,"ax"\n.byte 0x90\n.section .rodata,"a"\n.quad 1\n.data\n.quad 2\n.section .data.rel.ro,"aw"\n.quad 3\n.section .foo,"aw"\n.quad 4\n.bss\n.zero 8\n')
        script=self.script('SECTIONS { . = 0x10000; .text : { *(.text) } .rodata : { *(.rodata) } .data : { *(.data) } .bss : { *(.bss) } }')
        for setting in ['--section-start=.foo=0x700000','--section-start=.data.rel.ro=0x9000','-Tdata=0x500000','-Ttext=0x5000','-Tbss=0x9000',None]:
            flags=['-T',script]+([setting]if setting else[])
            for flavor in ['bald','ld.lld']:
                names=['.text','.text.a','.rodata','.data.rel.ro','.data','.foo','.bss']
                path=self.good(flavor,[obj],flags,True,output='ref');expected=self.facts(path,names)
                if not REFERENCE_ONLY:
                    self.assertEqual(self.facts(self.good(flavor,[obj],flags),names),expected,(flavor,setting));self.replay(flavor,[obj],flags)
        flags=['-T',script,'--section-start=.foo=0x8000','--section-start=.data.rel.ro=0x7000']
        path=self.good('ld.lld',[obj],flags,True,output='ref');expected=self.facts(path,['.foo','.data.rel.ro','.text'])
        self.assertEqual(expected['.text'][0][2],0x8008)
        if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[obj],flags),list(expected)),expected);self.replay('ld.lld',[obj],flags)

    def test_f1071_tls_aliases_keep_their_tls_output_identity(self):
        obj=self.obj('tls','.globl _start,tv\n.text\n_start: ret\nfn: ret\n.section .tdata,"awT",@progbits\n.type tv,@object\ntv: .long 1\n.size tv,4\n.data\n.quad 2\n.bss\n.zero 8\n')
        for before in [False,True]:
            script=self.script('SECTIONS { .text 0x1000 : { *(.text) } '+('.data : { *(.data) } .bss : { *(.bss) }'if before else'')+' .tdata : { *(.tdata) } '+(''if before else'.data : { *(.data) } .bss : { *(.bss) }')+' a4 = tv; a5 = tv + 2; }')
            for flavor in ['bald','ld.lld']:
                for dynamic in [False,True]:
                    flags=['-T',script]+(['-shared']if dynamic else[])
                    path=self.good(flavor,[obj],flags,True,output='ref');ref=Elf(path)
                    def facts(path):
                        image=Elf(path);return {name:(value[0],value[2],next((n for n,h in image.sections.items()if image.headers.index(h)==value[4]),value[4]))for name,value in image.symbols(dynamic).items()if name in ['a4','a5','tv']}
                    expected=facts(path)
                    if flavor=='ld.lld':self.assertEqual(expected['a4'][2],'.tdata');self.assertEqual(expected['a5'][2],'.tdata')
                    if not REFERENCE_ONLY:self.assertEqual(facts(self.good(flavor,[obj],flags)),expected);self.replay(flavor,[obj],flags)

    def test_f1074_lld_pie_body_relocations_follow_expression_provenance(self):
        expressions=['_start+4','ADDR(.text)','_start&~15','ALIGN(_start,16)','.','.-1','1?.:0','SIZEOF(.text)','CONSTANT(MAXPAGESIZE)','LOADADDR(.text)','MIN(_start,16)','-_start','_start*1','_start>>0','_start-ADDR(.text)','ABSOLUTE(.)','ABSOLUTE(_start)','ABSOLUTE(.+4)','MAX(_start,16)','!_start','_start==1','_start / 1','_start % 16','_start|3','_start^3','16+_start','_start - 4']
        obj=self.obj('provenance','.globl _start\n_start: ret\n.data\n'+''.join(f'.quad s{i}\n'for i in range(len(expressions))))
        assignments=' '.join(f's{i} = {expr};'for i,expr in enumerate(expressions))
        script=self.script('SECTIONS { . = SIZEOF_HEADERS; .dynsym : { *(.dynsym) } .dynstr : { *(.dynstr) } .rela.dyn : { *(.rela*) } .text : { *(.text) '+assignments+' } . = ALIGN(4096); .dynamic : { *(.dynamic) } .data : { *(.data) } .got : { *(.got) } }')
        def facts(path):
            image=Elf(path);data=image.sections['.data'];rel=image.sections.get('.rela.dyn');records=[]
            if rel:
                for at in range(rel[4],rel[4]+rel[5],24):
                    offset,info,addend=struct.unpack_from('<QQq',image.data,at)
                    if data[3]<=offset<data[3]+data[5]:records.append(((offset-data[3])//8,info&0xffffffff))
            return records,{n:v[4]==0xfff1 for n,v in image.symbols().items()if n.startswith('s')and n[1:].isdigit()}
        for flavor in ['bald','ld.lld']:
            flags=['-pie','-T',script];ref=self.good(flavor,[obj],flags,True,output='ref');expected=facts(ref)
            if flavor=='ld.lld':self.assertNotIn((7,8),expected[0]);self.assertIn((0,8),expected[0])
            if not REFERENCE_ONLY:self.assertEqual(facts(self.good(flavor,[obj],flags)),expected);self.replay(flavor,[obj],flags)

    def test_f542_insert_combines_scripts_independent_of_order_and_spelling(self):
        obj=self.obj('insert','.globl _start\n_start: ret\n.data\n.byte 2\n')
        full=self.script('SECTIONS { . = 0x100000; .text : { *(.text) } .data : { *(.data) } }','full.ld')
        insert=self.script('SECTIONS { .foo : { BYTE(1) } } INSERT AFTER .text;','insert.ld')
        for flags in [['-T',full,'-T',insert],['-T',insert,'-T',full],['-T',full,insert],[insert,'-T',full]]:
            ref=self.good('ld.lld',[obj],flags,True,output='ref');expected=self.facts(ref,['.text','.foo','.data'])
            self.assertEqual([expected[n][0][2]for n in ['.text','.foo','.data']],[0x100000,0x100001,0x100002])
            if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[obj],flags),list(expected)),expected);self.replay('ld.lld',[obj],flags)
            result,path=self.link('bald',[obj],flags,reference=True,output='ref')
            if not REFERENCE_ONLY:
                own,output=self.link('bald',[obj],flags)
                self.assertEqual(own.returncode==0,result.returncode==0)
                if result.returncode==0:
                    self.assertEqual(self.facts(output,['.text','.foo','.data']),self.facts(path,['.text','.foo','.data']));self.replay('bald',[obj],flags)
                else:self.assertIn('not found for insert',own.stderr.decode())
        # An earlier INSERT may target a later group's output. Moving the
        # later group does not also move the earlier inserted commands.
        combined=self.script('SECTIONS { .a : { BYTE(1) } } INSERT AFTER .b; SECTIONS { .b : { BYTE(2) } } INSERT AFTER .text; SECTIONS { .text 0x1000 : { *(.text) } .data : { *(.data) } }','combined.ld')
        ref=self.good('ld.lld',[obj],['-T',combined],True,output='ref');expected=self.facts(ref,['.a','.b','.text','.data'])
        if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[obj],['-T',combined]),list(expected)),expected);self.replay('ld.lld',[obj],['-T',combined])

    def test_f1049_classes_collect_in_definition_order_and_reference_once(self):
        for bits in [32,64]:
            obj=self.basic(bits);emulation=['-m','elf_i386']if bits==32 else[]
            definition='CLASS(c) { *(.text.a) *(.rodata) } '
            cases=[definition+'.text 0x1000 : { *(.text) } .class : { CLASS(c) } .data : { *(.data) }',
                   definition+'.text 0x1000 : { *(.text*) *(.rodata) } .class : { CLASS(c) } .data : { *(.data) }',
                   '.text 0x1000 : { *(.text*) *(.rodata) } '+definition+'.class : { CLASS(c) } .data : { *(.data) }',
                   definition+'.text 0x1000 : { *(.text) } .class : { CLASS(c) } .data : { *(.data) } .class2 : { CLASS(c) }',
                   definition+'CLASS(d) { *(.text.a) } .text 0x1000 : { *(.text) } .class2 : { CLASS(d) } .class : { CLASS(c) } .data : { *(.data) }',
                   'CLASS(c) { BYTE(1) } .text 0x1000 : { *(.text) } .class : { CLASS(c) }']
            for body in cases:
                script=self.script('ENTRY(_start) SECTIONS { '+body+' }');flags=[*emulation,'-T',script]
                ref=self.good('ld.lld',[obj],flags,True,output='ref');expected=self.facts(ref,['.text','.class','.class2','.data','.rodata','.text.a'])
                if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[obj],flags),list(expected)),expected,body);self.replay('ld.lld',[obj],flags)
                for reference in self.both():
                    result,_=self.link('bald',[obj],flags,reference=reference);self.assertNotEqual(result.returncode,0)
            script=self.script('ENTRY(_start) SECTIONS { CLASS(c) { KEEP(*(.text.a)) *(.rodata) } .text 0x1000 : { *(.text) } .class : { CLASS(c) } }')
            for gc in [False,True]:
                flags=[*emulation,'-T',script]+(['--gc-sections']if gc else[])
                ref=self.good('ld.lld',[obj],flags,True,output='ref');expected=self.facts(ref,['.text','.class','.data','.bss'])
                if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[obj],flags),list(expected)),expected);self.replay('ld.lld',[obj],flags)
            invalid=['.class : { CLASS(undefined) }', '.class : { CLASS(c) } '+definition,
                     definition+'.text : { *(.text*) }',definition+definition+'.class : { CLASS(c) }',
                     definition+'CLASS(d) { CLASS(c) } .class : { CLASS(d) }']
            for body in invalid:
                script=self.script('SECTIONS { '+body+' }');flags=[*emulation,'-T',script]
                for reference in self.both():
                    result,_=self.link('ld.lld',[obj],flags,reference=reference);self.assertNotEqual(result.returncode,0,body)
        # INCLUDES share class declarations and preserve cache dependency proofs.
        obj=self.basic();defs=self.script('CLASS(c) { *(.text.a) *(.rodata) }','classes.inc')
        body=self.script('CLASS(c)','class-body.inc')
        script=self.script(f'SECTIONS {{ INCLUDE {defs} .text 0x1000 : {{ *(.text) }} .class : {{ INCLUDE {body} }} .data : {{ *(.data) }} }}')
        flags=['-T',script];ref=self.good('ld.lld',[obj],flags,True,output='ref');expected=self.facts(ref,['.text','.class','.data'])
        if not REFERENCE_ONLY:
            self.assertEqual(self.facts(self.good('ld.lld',[obj],flags),list(expected)),expected);self.replay('ld.lld',[obj],flags)
            defs.write_text('CLASS(c) { *(.rodata) *(.text.a) }')
            self.compare('ld.lld',[obj],flags)
            ref=self.good('ld.lld',[obj],flags,True,output='ref');self.assertEqual(self.facts(self.root/'out',list(expected)),self.facts(ref,list(expected)))

if __name__=='__main__':unittest.main()
