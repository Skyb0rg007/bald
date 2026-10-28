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

    def pointer(self,image,address,bits):
        value=int.from_bytes(image.bytes_at(address,bits//8),'little')
        for name in ['.rela.dyn','.rel.dyn']:
            section=image.sections.get(name)
            if section is None:continue
            for at in range(section[4],section[4]+section[5],section[9]):
                offset,info=struct.unpack_from('<QQ' if bits==64 else '<II',image.data,at)
                if offset!=address or info& (0xffffffff if bits==64 else 0xff)!=8:continue
                if name=='.rela.dyn':value=struct.unpack_from('<q' if bits==64 else '<i',image.data,at+bits//4)[0]
                return value,True
        return value,False

    def srec_records(self,path):
        lines=path.read_bytes().splitlines();records=[]
        for line in lines:
            self.assertTrue(line.startswith(b'S'));kind=int(chr(line[1]));self.assertIn(kind,range(10))
            record=bytes.fromhex(line[2:].decode());self.assertEqual(record[0],len(record)-1)
            self.assertEqual(sum(record)&255,255);records.append((kind,record))
        self.assertEqual(records[0][0],0);header=records[0][1]
        self.assertEqual(header[1:3],bytes(2))
        names={str(path).encode()[:40],path.name.encode()[:40],str(path.relative_to(self.root)).encode()[:40]}
        self.assertIn(header[3:-1],names)
        self.assertIn(records[-1][0],[7,8,9])
        return records[1:]

    def replay(self,flavor,objects,flags):
        if REFERENCE_ONLY:return
        if '--oformat=srec' in flags:
            # S0 names each output; all memory/entry records and checksums remain exact.
            for _ in range(2):
                retained,image=self.link(flavor,objects,flags,warm=True)
                fresh,cold=self.link(flavor,objects,[*flags,'--incremental'],output='fresh/out')
                self.assertEqual(retained.returncode,0,retained.stderr);self.assertEqual(fresh.returncode,0,fresh.stderr)
                self.assertEqual(self.srec_records(image),self.srec_records(cold))
            self.assertIn(b'null-link:',retained.stderr)
            return
        self.compare(flavor,objects,flags)
        _,stats=self.compare(flavor,objects,flags)
        self.assertIn('null-link:',stats)

    def basic(self,bits=64):
        return self.obj('base'+str(bits),'.globl _start\n.text\n_start: ret\n.section .text.a,"ax"\n.byte 1,2,3\n.section .rodata,"a"\n.byte 7\n.data\n.globl d\nd: .'+('quad'if bits==64 else'long')+' d\n.bss\n.zero 16\n',
                        'x86_64-linux-gnu'if bits==64 else'i386-linux-gnu')

    def anchor_object(self,bits=64,weak=False,dead=False):
        return self.obj('ehdr'+str(bits)+str(weak)+str(dead),
            ('.weak __ehdr_start\n'if weak else'')+'.globl _start\n.text\n_start: ret\n'+
            ('.section .data.dead,"aw"\n'if dead else'.data\n')+'.globl ptr\nptr: .'+('quad'if bits==64 else'long')+' __ehdr_start\n',
            'x86_64-linux-gnu'if bits==64 else'i386-linux-gnu')

    def test_f540_header_mapping_symbol_metadata_and_lld_modes(self):
        for bits in [32,64]:
            obj=self.anchor_object(bits)
            machine=['-m','elf_i386']if bits==32 else[]
            unmapped=self.script('SECTIONS { .text 0x10000 : { *(.text) } .data : { *(.data) } }','unmapped.ld')
            mapped=self.script('SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } .data : { *(.data) } }','mapped.ld')
            declared=self.script('PHDRS { image PT_LOAD FILEHDR PHDRS FLAGS(7); } SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } :image .data : { *(.data) } :image }','declared.ld')
            for flavor in ['bald','ld.lld']:
                cases=[[],['-T',mapped],['-T',declared]]
                if flavor=='ld.lld':cases += [['-T',unmapped],['-N'],['-n'],['--image-base=0x90000'],['--image-base=0x90000','-T',unmapped]]
                for flags in cases:
                    flags=machine+flags
                    ref=Elf(self.good(flavor,[obj],flags,True,output='ref'))
                    expected=ref.symbols()['__ehdr_start']
                    self.assertEqual(expected[2:4],(0,0));self.assertNotEqual(expected[4],0xfff1)
                    self.assertEqual(expected[5],2 if flavor=='ld.lld'else 0)
                    ptr=ref.symbols()['ptr'][0]
                    self.assertEqual(int.from_bytes(ref.bytes_at(ptr,bits//8),'little'),expected[0])
                    if not REFERENCE_ONLY:
                        candidate=Elf(self.good(flavor,[obj],flags))
                        self.assertEqual(candidate.symbols()['__ehdr_start'],expected)
                        self.assertEqual(int.from_bytes(candidate.bytes_at(candidate.symbols()['ptr'][0],bits//8),'little'),expected[0])
                        self.replay(flavor,[obj],flags)

    def test_f540_gnu_unmapped_strong_weak_raw_gc_and_overrides(self):
        for bits in [32,64]:
            strong=self.anchor_object(bits);weak=self.anchor_object(bits,True)
            machine=['-m','elf_i386']if bits==32 else[]
            script=self.script('SECTIONS { .text 0x10000 : { *(.text) } .data : { *(.data) } }')
            for mode in [[],['-shared']]:
                flags=machine+['-T',script]+mode
                for policy in [[],['--warn-unresolved-symbols'],['--unresolved-symbols=ignore-all']]:
                    for reference in self.both():
                        result,_=self.link('bald',[strong],flags+policy,reference=reference)
                        self.assertNotEqual(result.returncode,0);self.assertIn(b'__ehdr_start',result.stderr)
                for obj,extra in [(weak,[]),(strong,['--noinhibit-exec'])]:
                    for reference in self.both():
                        image=Elf(self.good('bald',[obj],flags+extra,reference,output='ref'if reference else'out'))
                        self.assertNotIn('__ehdr_start',image.symbols());self.assertNotIn('__ehdr_start',image.symbols(True))
                        self.assertEqual(image.bytes_at(image.symbols()['ptr'][0],bits//8),bytes(bits//8))
                        if obj==weak:
                            for name,row in image.sections.items():
                                if row[1]in(4,9):
                                    word='Q'if bits==64 else'I';mask=0xffffffff if bits==64 else 0xff
                                    for at in range(row[4],row[4]+row[5],row[9]):self.assertEqual(struct.unpack_from('<'+word,image.data,at+bits//8)[0]&mask,0)
                    if not REFERENCE_ONLY:self.replay('bald',[obj],flags+extra)
            for magic in ['-N','-n']:
                flags=machine+[magic]
                for reference in self.both():
                    result,_=self.link('bald',[strong],flags,reference=reference)
                    self.assertNotEqual(result.returncode,0);self.assertIn(b'__ehdr_start',result.stderr)
                    image=Elf(self.good('bald',[weak],flags,reference,output='ref'if reference else'out'))
                    self.assertNotIn('__ehdr_start',image.symbols());self.assertEqual(image.bytes_at(image.symbols()['ptr'][0],bits//8),bytes(bits//8))
                if not REFERENCE_ONLY:self.replay('bald',[weak],flags)
            for form in ['binary','ihex','srec']:
                flags=machine+['--oformat='+form,'-T',script]
                for reference in self.both():
                    result,_=self.link('bald',[strong],flags,reference=reference)
                    self.assertNotEqual(result.returncode,0);self.assertIn(b'__ehdr_start',result.stderr)
                    path=self.good('bald',[weak],flags,reference,output='ref'if reference else'out')
                    if form=='binary':self.assertEqual(path.read_bytes(),b'\xc3'+bytes(bits//8))
                    else:
                        raw=self.root/('decoded'+str(reference))
                        self.checked(['objcopy','-I',form,'-O','binary',path,raw]);self.assertEqual(raw.read_bytes(),b'\xc3'+bytes(bits//8))
                if not REFERENCE_ONLY:self.replay('bald',[weak],flags)
            # A collected strong relocation does not create an undefined reference.
            dead=self.anchor_object(bits,False,True);flags=machine+['-T',script,'--gc-sections','-e','_start']
            for reference in self.both():self.good('bald',[dead],flags,reference,output='ref'if reference else'out')
            # A forced undefined name without a live relocation is not a GNU error.
            no_ref=self.obj('forced'+str(bits),'.globl _start\n.text\n_start: ret\n','x86_64-linux-gnu'if bits==64 else'i386-linux-gnu')
            flags=machine+['-T',script,'-u','__ehdr_start']
            for reference in self.both():self.assertNotIn('__ehdr_start',Elf(self.good('bald',[no_ref],flags,reference,output='ref'if reference else'out')).symbols())
            # Explicit definitions keep their ordinary metadata and win over the anchor.
            for flavor in ['bald','ld.lld']:
                for definition,value in [('0x1234',0x1234),('_start',0x10000)]:
                    flags=machine+['-T',script,'--defsym=__ehdr_start='+definition]
                    ref=Elf(self.good(flavor,[strong],flags,True,output='ref')).symbols()['__ehdr_start']
                    self.assertEqual(ref[0],value)
                    if not REFERENCE_ONLY:self.assertEqual(Elf(self.good(flavor,[strong],flags)).symbols()['__ehdr_start'],ref);self.replay(flavor,[strong],flags)

    def test_f540_raw_lld_and_header_mapping_edits(self):
        for bits in [32,64]:
            machine=['-m','elf_i386']if bits==32 else[]
            for weak in [False,True]:
                obj=self.anchor_object(bits,weak)
                for source in [None,'OUTPUT_FORMAT(binary)','SECTIONS { .text 0x10000 : { *(.text) } .data : { *(.data) } }']:
                    flags=machine+['--oformat=binary']+([]if source is None else['-T',self.script(source)])
                    expected=self.good('ld.lld',[obj],flags,True,output='ref').read_bytes()
                    if not REFERENCE_ONLY:self.assertEqual(self.good('ld.lld',[obj],flags).read_bytes(),expected);self.replay('ld.lld',[obj],flags)
            weak=self.anchor_object(bits,True)
            script=self.script('')
            for flavor in ['bald','ld.lld']:
                for mapped in [True,False,True]:
                    script.write_text('SECTIONS { '+('. = 0x10000 + SIZEOF_HEADERS; .text : 'if mapped else'.text 0x10000 : ')+'{ *(.text) } .data : { *(.data) } }')
                    flags=machine+['-T',script,'-shared']
                    reference=Elf(self.good(flavor,[weak],flags,True,output='ref'))
                    if not REFERENCE_ONLY:
                        self.compare(flavor,[weak],flags)
                        actual=Elf(self.root/'out')
                        self.assertEqual(actual.symbols().get('__ehdr_start'),reference.symbols().get('__ehdr_start'))
                        # RELA's stored word is ignored; compare the relocated value and bias.
                        self.assertEqual(self.pointer(actual,actual.symbols()['ptr'][0],bits),self.pointer(reference,reference.symbols()['ptr'][0],bits))
                        self.replay(flavor,[weak],flags)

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
        def mapping(image):
            result={}
            for name in ['.text','.data','.k']:
                section=image['sections'][name][0];address,size=section[3],section[5]
                load=next(p for p in image['programs']if p[0]==1 and p[3]<=address and address+size<=p[3]+p[5])
                required=4|(2 if section[2]&1 else 0)|(1 if section[2]&4 else 0)
                self.assertEqual(load[1]&required,required)
                at=load[2]+address-load[3]
                result[name]=(address,load[4]+address-load[3],image['data'][at:at+size],load[1])
            return result
        permissions={}
        for declared in [False,True]:
            for literal in [False,True]:
                phdrs='PHDRS { code PT_LOAD FLAGS(5); data PT_LOAD FLAGS(6); tail PT_LOAD FLAGS(6); } 'if declared else''
                body=('.e : AT(ADDR(.e)+4096) {} '+(':NONE 'if declared else'')if not literal else'')+'. = ALIGN(4096); .k : '+('AT(ADDR(.k)+4096) 'if literal else'')+'{ *(.k) } '+(':tail 'if declared else'')
                script=self.script(phdrs+'SECTIONS { . = 0x10000; .text : { *(.text) } '+(':code 'if declared else'')+'.data : { *(.data) } '+(':data 'if declared else'')+body+' }')
                for flavor in ['bald','ld.lld']:
                    ref=elf(self.good(flavor,[obj],['-T',script],True,output='ref'));expected=mapping(ref)
                    self.assertEqual(expected['.k'][1],0x12000 if literal or flavor=='ld.lld'else 0x11000)
                    if not REFERENCE_ONLY:
                        own=elf(self.good(flavor,[obj],['-T',script]));actual=mapping(own)
                        self.assertEqual({n:v[:3]for n,v in actual.items()},{n:v[:3]for n,v in expected.items()})
                        if declared:self.assertEqual([p for p in own['programs']if p[0]==1],[p for p in ref['programs']if p[0]==1])
                        else:
                            # Keep the inherited same-page segment policy; literal
                            # AT has the same permissions as empty-section carry.
                            values={n:v[3]for n,v in actual.items()}
                            if flavor in permissions:self.assertEqual(values,permissions[flavor])
                            permissions[flavor]=values
                        self.replay(flavor,[obj],['-T',script])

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
        expressions=['_start+4','ADDR(.text)','_start&~15','ALIGN(_start,16)','.','.-1','1?.:0','SIZEOF(.text)','CONSTANT(MAXPAGESIZE)','LOADADDR(.text)','MIN(_start,16)','-_start','_start*1','_start>>0','_start-ADDR(.text)','ABSOLUTE(.)','ABSOLUTE(_start)','ABSOLUTE(.+4)','MAX(_start,16)','!_start','_start==1','_start / 1','_start % 16','_start|3','_start^3','16+_start','_start - 4','SEGMENT_START("text-segment",_start)','SEGMENT_START("text-segment",.)','SEGMENT_START("text-segment",ABSOLUTE(.))','SEGMENT_START("text-segment",1 ? _start : 0)']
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
                if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[obj],flags),['.text','.class','.class2','.data','.rodata','.text.a']),expected,body);self.replay('ld.lld',[obj],flags)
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
            ref=self.good('ld.lld',[obj],flags,True,output='ref');cold=self.good('ld.lld',[obj],flags);self.assertEqual(self.facts(cold,list(expected)),self.facts(ref,list(expected)))

    def test_f1049_classes_across_explicit_scripts_and_global_validation(self):
        for bits in [32,64]:
            obj=self.basic(bits);machine=['-m','elf_i386']if bits==32 else[]
            first=self.script('SECTIONS { CLASS(c) { KEEP(*(.text.a)) *(.rodata) } }','class-first.ld')
            second=self.script('SECTIONS { CLASS(d) { *(.rodata) *(.data) } }','class-second.ld')
            last=self.script('SECTIONS { .text 0x10000 : { *(.text) } .d : { CLASS(d) } .c : { CLASS(c) } .again : { CLASS(c) } .data : { *(.data) } }','class-last.ld')
            for gc in [[],['--gc-sections','-e','_start']]:
                flags=machine+['-T',first,'-T',second,'-T',last]+gc
                reference=self.good('ld.lld',[obj],flags,True,output='ref')
                expected=self.facts(reference,['.text','.c','.d','.again','.data'])
                self.assertIn('.c',expected);self.assertIn('.again',expected)
                if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[obj],flags),list(expected)),expected);self.replay('ld.lld',[obj],flags)
            common=self.obj('class-common'+str(bits),'.comm common,8,8\n.globl _start\n.text\n_start: ret\n','x86_64-linux-gnu'if bits==64 else'i386-linux-gnu')
            for body in ['CLASS(c) { *(COMMON) } .ordinary : { *(COMMON) } .class : { CLASS(c) }',
                         '.ordinary : { *(COMMON) } CLASS(c) { *(COMMON) } .class : { CLASS(c) }',
                         'CLASS(c) { *(COMMON) } CLASS(d) { *(COMMON) } .other : { CLASS(d) } .class : { CLASS(c) }',
                         'CLASS(c) { *(COMMON) } .class : { CLASS(c) } .again : { CLASS(c) }']:
                script=self.script('SECTIONS { .text 0x10000 : { *(.text) } '+body+' }','common-class.ld');flags=machine+['-T',script]
                reference=self.good('ld.lld',[common],flags,True,output='ref');expected=self.facts(reference,['.class','.ordinary','.other','.again'])
                if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[common],flags),list(expected)),expected);self.replay('ld.lld',[common],flags)
            aligned=self.obj('class-aligned'+str(bits),'.globl _start\n.text\n_start: ret\n.section .rodata.aligned,"a",@progbits\n.p2align 5\n.byte 7\n.data\n.byte 9\n', 'x86_64-linux-gnu'if bits==64 else'i386-linux-gnu')
            for mixed in [False,True]:
                script=self.script('SECTIONS { CLASS(c) { *(.rodata.aligned) } .text 0x10000 : { *(.text) } .one : { CLASS(c) '+('*(.data)'if mixed else'')+' } .data : { *(.data) } .again : { CLASS(c) } }','class-aligned.ld')
                for gc in [[],['--gc-sections','-e','_start']]:
                    flags=machine+['-T',script]+gc
                    expected=self.facts(self.good('ld.lld',[aligned],flags,True,output='ref'),['.one','.again','.data'])
                    if not REFERENCE_ONLY:self.assertEqual(self.facts(self.good('ld.lld',[aligned],flags),['.one','.again','.data']),expected);self.replay('ld.lld',[aligned],flags)
            # Editing a class definition changes the retained selector and invalidates reuse.
            first.write_text('SECTIONS { CLASS(c) { *(.text.a) } }')
            flags=machine+['-T',first,'-T',second,'-T',last]
            expected=self.facts(self.good('ld.lld',[obj],flags,True,output='ref'),['.c','.d','.again'])
            if not REFERENCE_ONLY:self.compare('ld.lld',[obj],flags);self.assertEqual(self.facts(self.good('ld.lld',[obj],flags),list(expected)),expected);self.replay('ld.lld',[obj],flags)
            for scripts in [[first],[last,first],[first,first,last]]:
                flags=machine+[item for script in scripts for item in ['-T',script]]
                for reference in self.both():
                    result,_=self.link('ld.lld',[obj],flags,reference=reference)
                    self.assertNotEqual(result.returncode,0);self.assertIn(b'class',result.stderr.lower())

    def test_f1072_selected_types_use_real_conditions_and_assignment_history(self):
        cases=[('x86_64-linux-gnu',[],'.text\n.globl _start,fn,obj,same\n_start: ret\n.type fn,@function\n.type same,@object\nsame:\nfn: ret\n.data\n.type obj,@object\nobj: .quad 1\n'),
               ('i386-linux-gnu',['-m','elf_i386'],'.text\n.globl _start,fn,obj,same\n_start: ret\n.type fn,@function\n.type same,@object\nsame:\nfn: ret\n.data\n.type obj,@object\nobj: .long 1\n'),
               ('armv7-linux-gnueabi',['-m','armelf_linux_eabi'],'.syntax unified\n.thumb\n.text\n.globl _start,fn,obj,same\n.thumb_func\n_start: bx lr\n.type same,%object\nsame:\n.type fn,%function\n.thumb_func\nfn: bx lr\n.data\n.type obj,%object\nobj: .long 1\n')]
        for target,emulation,source in cases:
            obj=self.obj('selected'+target,source,target)
            script=self.script('SECTIONS { .text 0x1000 : { *(.text) b1 = . > fn ? fn : same; b2 = . > fn ? same : fn; } .data : { *(.data) } t1 = obj > fn ? obj : fn; t2 = obj < fn ? obj : fn; t3 = fn > 0 ? obj : fn; t4 = SEGMENT_START("text-segment", fn); t5 = SEGMENT_START("data-segment", obj); repeated = SEGMENT_START("text-segment", fn); direct = fn; future = t1; h = 0; before = SEGMENT_START("text-segment", h); h1 = h ? fn : obj; h = 1; after = SEGMENT_START("text-segment", h); h2 = h ? fn : obj; h = 0; }')
            for kind in [[],['-r'],['-shared']]:
                flags=[*emulation,*kind,'-T',script]
                path=self.good('ld.lld',[obj],flags,True,output='ref');ref=Elf(path)
                names=['b1','b2','t1','t2','t3','t4','t5','repeated','direct','future','before','after','h1','h2']
                expected={n:ref.symbols()[n][2]for n in names}
                self.assertNotEqual(expected['b1'],expected['b2'])
                self.assertEqual(expected['t4'],2);self.assertEqual(expected['t5'],1)
                self.assertEqual(ref.symbols()['before'][0],0);self.assertEqual(ref.symbols()['after'][0],1)
                if not REFERENCE_ONLY:
                    own=Elf(self.good('ld.lld',[obj],flags));self.assertEqual({n:own.symbols()[n][2]for n in names},expected,(target,kind))
                    # Automatic dynamic sections can shift the input .data VMA;
                    # compare alias identity to its actual input, not that policy.
                    for image in [own,ref]:
                        for name in ['t4','repeated','direct']:
                            self.assertEqual(image.symbols()[name][:3],image.symbols()['fn'][:3])
                        self.assertEqual(image.symbols()['before'][0],0);self.assertEqual(image.symbols()['after'][0],1)
                    if kind==['-shared']:self.assertEqual({n:own.symbols(True)[n][2]for n in names},{n:ref.symbols(True)[n][2]for n in names})
                    self.replay('ld.lld',[obj],flags)
        ifunc=self.obj('typed-ifunc','.globl _start,pick,impl\n.hidden impl\n.type pick,@gnu_indirect_function\n.type impl,@function\n.text\n_start: call selected\nmov %eax,%edi\nmov $60,%eax\nsyscall\npick: lea impl(%rip),%rax\nret\nimpl: mov $37,%eax\nret\n.data\n.quad selected\n')
        script=self.script('SECTIONS { . = 0x400000 + SIZEOF_HEADERS; .text : { *(.text) } .iplt : { *(.iplt) } .rela.dyn : { *(.rela*) } . = ALIGN(4096); .data : { *(.data) *(.got*) } selected = _start > 0 ? pick : impl; }')
        flags=['-shared','-T',script]
        reference=self.good('ld.lld',[ifunc],flags,True,output='ref')
        # The shared object publishes the chosen IFUNC type and leaves its
        # preemptible pointer/call records for the runtime linker.
        def ifunc_facts(path):
            image=Elf(path);types=[]
            for name,row in image.sections.items():
                if row[1]==4:
                    types.extend(struct.unpack_from('<QQq',image.data,at)[1]&0xffffffff for at in range(row[4],row[4]+row[5],24))
            return image.symbols()['selected'][2],image.symbols(True)['selected'][2],types.count(1),types.count(7)
        expected=ifunc_facts(reference)
        self.assertEqual(expected[:2],(10,10));self.assertGreater(expected[2]+expected[3],0)
        if not REFERENCE_ONLY:self.assertEqual(ifunc_facts(self.good('ld.lld',[ifunc],flags)),expected);self.replay('ld.lld',[ifunc],flags)
        # GNU retains its own type propagation for ordinary aliases and constant choices.
        obj=self.obj('gnu-types',cases[0][2]);script=self.script('SECTIONS { .text 0x1000 : { *(.text) } .data : { *(.data) } a = fn; b = 1 ? obj : fn; c = SEGMENT_START("text-segment",fn); }')
        ref=Elf(self.good('bald',[obj],['-T',script],True,output='ref'));expected={n:ref.symbols()[n][2]for n in ['a','b','c']}
        if not REFERENCE_ONLY:self.assertEqual({n:Elf(self.good('bald',[obj],['-T',script])).symbols()[n][2]for n in expected},expected)

    def test_f1072_runtime_thumb_tls_and_ifunc_choices(self):
        thumb=self.obj('choice-thumb','.syntax unified\n.thumb\n.text\n.globl _start,fn,obj\n.thumb_func\n_start: bl selected\nmovs r7,#1\nsvc #0\n.type fn,%function\n.thumb_func\nfn: movs r0,#37\nbx lr\n.data\n.type obj,%object\nobj: .long 0\n','armv7-linux-gnueabi')
        script=self.script('SECTIONS { .text 0x10000 : { *(.text) } . = ALIGN(4096); .data : { *(.data) } selected = _start > 0 ? fn : obj; }')
        for reference in self.both():
            path=self.good('ld.lld',[thumb],['-T',script],reference,output='ref'if reference else'out')
            self.assertEqual(self.tool(['qemu-arm-static',path]).returncode,37)
        if not REFERENCE_ONLY:self.replay('ld.lld',[thumb],['-T',script]);self.assertEqual(self.tool(['qemu-arm-static',self.root/'out']).returncode,37)
        tls=self.obj('choice-tls','.globl _start,tv,tv2\n.type selected,@tls_object\n.text\n_start: lea tcb+16(%rip),%rsi\nmovl $45,-8(%rsi)\nmovl $99,-4(%rsi)\nmov $0x1002,%edi\nmov $158,%eax\nsyscall\nmov %fs:selected@TPOFF,%edi\nmov $60,%eax\nsyscall\n.section .tdata,"awT",@progbits\n.type tv,@tls_object\ntv: .long 45\n.type tv2,@tls_object\ntv2: .long 99\n.bss\n.p2align 4\ntcb: .zero 32\n')
        script=self.script('SECTIONS { .text 0x400000 + SIZEOF_HEADERS : { *(.text) } . = ALIGN(4096); .tdata : { *(.tdata) } .bss : { *(.bss) } selected = _start > 0 ? tv : tv2; }')
        for reference in self.both():
            path=self.good('ld.lld',[tls],['-T',script],reference,output='ref'if reference else'out');self.assertEqual(self.tool([path]).returncode,45)
        if not REFERENCE_ONLY:self.replay('ld.lld',[tls],['-T',script]);self.assertEqual(self.tool([self.root/'out']).returncode,45)
        ifunc=self.obj('choice-ifunc','.globl _start,pick,impl\n.type pick,@gnu_indirect_function\n.type impl,@function\n.text\n_start: lea __rela_start(%rip),%r12\nlea __rela_end(%rip),%r13\n1: cmp %r13,%r12\njae 2f\ncmpl $37,8(%r12)\njne 3f\nmov (%r12),%rbx\ncall *16(%r12)\nmov %rax,(%rbx)\n3: add $24,%r12\njmp 1b\n2: call selected\nmov %eax,%edi\nmov $60,%eax\nsyscall\npick: lea impl(%rip),%rax\nret\nimpl: mov $37,%eax\nret\n.data\n.quad pick,selected\n')
        script=self.script('SECTIONS { .text 0x400000 + SIZEOF_HEADERS : { *(.text) *(.iplt) *(.plt) } .rela.iplt ALIGN(4096) : { __rela_start = .; *(.rela*) __rela_end = .; } . = ALIGN(4096); .data : { *(.data) *(.igot*) *(.got*) } selected = _start > 0 ? pick : impl; }')
        for reference in self.both():
            path=self.good('ld.lld',[ifunc],['-T',script],reference,output='ref'if reference else'out');self.assertEqual(self.tool([path]).returncode,37)
        if not REFERENCE_ONLY:self.replay('ld.lld',[ifunc],['-T',script]);self.assertEqual(self.tool([self.root/'out']).returncode,37)

if __name__=='__main__':unittest.main()
