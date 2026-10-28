#!/usr/bin/env python3
"""Remaining round-two ELF layout witnesses, ordinary and cached controls."""
import struct
import shutil
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, elf, elf_object
Audit.binary=Path(sys.argv.pop(1)).resolve()

class Extra(Audit):
    def script(self,text):
        p=self.root/'layout.ld';p.write_text(text);return ['-T',p]
    def images(self,objects,flags,flavor='ld.lld',reference_tool=None):
        if reference_tool:
            reference=self.root/'reference';ref=self.tool([reference_tool,*flags,*objects,'-o',reference])
        else:ref,reference=self.link(flavor,objects,flags,output='reference',reference=True)
        self.assertEqual(ref.returncode,0,ref.stderr.decode(errors='replace'))
        normal,ordinary=self.link(flavor,objects,flags,output='ordinary')
        self.assertEqual(normal.returncode,0,normal.stderr.decode(errors='replace'))
        output,_=self.compare(flavor,objects,flags)
        return [(elf(p),p) for p in [reference,ordinary,output]]
    def symbols(self,path):
        return {p[-1].decode():int(p[0],16) for line in self.checked(['llvm-nm','-n',path]).splitlines() if len(p:=line.split())==3}
    def test_F776_phdrs_keep_implicit_architecture_headers(self):
        cases=[('armv7a-none-linux-gnueabi','.syntax unified\n.text\n.globl _start\n_start: .fnstart\nbx lr\n.cantunwind\n.fnend\n',0x70000001),('riscv64-linux-gnu','.attribute arch,"rv64i2p1"\n.text\n.globl _start\n_start: ret\n',0x70000003)]
        for target,source,kind in cases:
            obj=self.obj('architecture',source,target)
            for explicit in [False,True]:
                headers='PHDRS { text PT_LOAD; '+('special '+hex(kind)+';' if explicit else '')+' }'
                for image,path in self.images([obj],self.script(headers+' SECTIONS { . = 0x10000 + SIZEOF_HEADERS; .text : { *(.text) } :text '+((' .ARM.exidx : { *(.ARM.exidx) } :text :special' if kind==0x70000001 else ' .riscv.attributes : { *(.riscv.attributes) } :special') if explicit else '')+' }')):
                    self.assertEqual(sum(p[0]==kind for p in image['programs']),2 if explicit and path.name=='reference' else 1,f'{target} explicit={explicit} {path.name}')
    def test_F780_phdr_plan_matches_empty_unmapped_and_zero_base_images(self):
        empty=self.root/'empty.o';elf_object(empty,[{'name':'.debug_info','type':1,'data':b'X'}])
        text=self.obj('text','.globl _start\n_start: ret\n')
        collected=self.obj('collected','.section .gone,"a"\n.quad 0\n')
        for objects,flags in [([empty],[]),([text],['--gc-sections','-e','0']),([collected],['--gc-sections','-e','0']),([text],['--image-base=0','-Ttext=0']),([text],['--image-base=0','-Ttext=0x10'])]:
            for image,_ in self.images(objects,flags):
                self.assertTrue(image['programs'])
                for phdr in [p for p in image['programs'] if p[0]==6]:
                    self.assertTrue(any(p[0]==1 and p[2]<=phdr[2] and phdr[2]+phdr[5]<=p[2]+p[5] for p in image['programs']))
        # Mold's section-order extension has no LLD reference, but promises
        # the same ELF invariant when headers are intentionally left unmapped.
        for flavor in ['ld.lld','bald']:
            result,path=self.link(flavor,[text],['-static','--section-order=TEXT DATA BSS RODATA'])
            self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
            self.assertFalse(any(p[0]==6 for p in elf(path)['programs']))
    def test_F781_referenced_empty_identifier_descriptions_keep_bounds(self):
        for weak in [False,True]:
            obj=self.obj('empty-set',('.weak __start_empty1,__stop_empty1\n.hidden __start_empty1,__stop_empty1\n' if weak else '')+'.globl _start\n_start: movq __start_empty1@GOTPCREL(%rip),%rax\nmovq __stop_empty1@GOTPCREL(%rip),%rax\n')
            for flags in [[],['--gc-sections']]:
                for image,path in self.images([obj],self.script('SECTIONS { . = 0x1000; .text : { *(.text) } empty1 : { *(empty1) } }')+flags):
                    section=image['sections']['empty1'][0];symbols=self.symbols(path)
                    self.assertEqual(section[5],0)
                    self.assertEqual((symbols['__start_empty1'],symbols['__stop_empty1']),(section[3],section[3]))
                    self.assertGreater(section[3],0x1000)
    def test_F863_note_runs_split_at_load_address_boundaries(self):
        obj=self.obj('notes','.section .note.a,"a",@note\n.quad 0\n.section .note.b,"a",@note\n.quad 0\n')
        for flavor in ['ld.lld','bald']:
            for second in [0x2000,0x1008]:
                for image,_ in self.images([obj],self.script('SECTIONS { .note.a : AT(0x1000) { *(.note.a) } .note.b : AT('+hex(second)+') { *(.note.b) } }'),flavor):
                    notes=[p for p in image['programs'] if p[0]==4]
                    self.assertEqual([(p[4],p[5])for p in notes],[(0x1000,16)] if flavor=='bald' and second==0x1008 else [(0x1000,8),(second,8)],f'{flavor} second={second:#x}')

    def test_F788_discarded_dynamic_keeps_live_plt_provider_and_slot(self):
        provider=self.obj('provider','.globl bar\nbar: ret\n')
        result,dso=self.link('ld.lld',[provider],['-shared','-soname','libprovider.so'],output='libprovider.so',reference=True)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        caller=self.obj('caller','.globl _start\n_start: call bar@PLT\nret\n')
        for flavor in ['ld.lld','bald']:
            for image,path in self.images([caller,dso],['-shared','-z','norelro',*self.script('SECTIONS { . = 0x10000; .text : { *(.text) } /DISCARD/ : { *(.dynamic) } }')],flavor):
                self.assertNotIn('.dynamic',image['sections'])
                records=[record for name,(header,payload) in image['sections'].items() if header[1]==4 for record in struct.iter_unpack('<QQq',payload) if record[1]&0xffffffff==7]
                self.assertEqual(len(records),1)
                self.assertEqual(records[0][1]&0xffffffff,7)
                got=image['sections']['.got.plt'][0]
                self.assertTrue(got[3]<=records[0][0]<got[3]+got[5])
                self.assertGreater(image['sections']['.plt'][0][5],0)

    def test_F885_small_data_grouping_and_bss_order(self):
        tool=shutil.which('riscv64-linux-gnu-ld')
        if not tool:self.skipTest('RISC-V GNU reference unavailable')
        source='.text\n.globl _start\n_start: ret\n.data\n.quad 8\n.quad cst\n.bss\n.zero 0x10000\n'
        for name,flags,kind,value in [('.sdata.x','aw','progbits',1),('.gnu.linkonce.s.x','aw','progbits',2),('.srodata.cst8','aM','progbits',3),('.srodata.x','a','progbits',4),('.sdata2.x','a','progbits',5),('.gnu.linkonce.s2.x','a','progbits',6),('.sbss.x','aw','nobits',0),('.scommon','aw','nobits',0),('.gnu.linkonce.sb.x','aw','nobits',0),('.sbss2.x','a','nobits',0),('.gnu.linkonce.sb2.x','a','nobits',0)]:
            source+='.section '+name+',"'+flags+'",@'+kind+(',8' if 'M' in flags else '')+'\n'+('cst:\n' if name=='.srodata.cst8' else '')+'.quad '+str(value)+'\n'
        obj=self.obj('small',source,'riscv64-linux-gnu')
        for shared in [False,True]:
            for image,path in self.images([obj],['-shared'] if shared else ['-static'],'bald',tool):
                self.assertIn('.sdata',image['sections']);self.assertIn('.sbss',image['sections'])
                self.assertLess(image['sections']['.sbss'][0][3],image['sections']['.bss'][0][3])
                for name in ['.sdata.x','.sbss.x','.srodata.x','.srodata.cst8','.scommon','.gnu.linkonce.s2.x','.gnu.linkonce.sb2.x']:
                    self.assertNotIn(name,image['sections'])
                self.assertEqual(image['sections']['.sdata'][0][5],48 if shared else 32)
                self.assertEqual(struct.unpack_from('<QQ',image['sections']['.sdata'][1]),(3,4))
                if not shared:self.assertEqual(struct.unpack_from('<Q',image['sections']['.data'][1],8)[0],self.symbols(path)['cst'])
                self.assertEqual(image['sections']['.sbss'][0][5],40 if shared else 24)
                if not shared:
                    self.assertEqual(image['sections']['.sdata2'][0][5],16)
                    self.assertEqual(image['sections']['.sbss2'][0][5],16)
    def test_F885_other_small_data_targets_match_grouping_order_and_bindings(self):
        targets=[('powerpc-linux-gnu',4),('powerpc64-linux-gnu',8),('powerpc64le-linux-gnu',8),('loongarch64-linux-gnu',8),('sh4-linux-gnu',4)]
        checked=[]
        for prefix,width in targets:
            assembler,linker=shutil.which(prefix+'-as'),shutil.which(prefix+'-ld')
            if not assembler or not linker:continue
            word='.quad' if width==8 else '.long'
            source='.text\n.globl _start\n_start: nop\n.data\n'+word+' 8\n'+word+' cst\n.bss\n.zero 65536\n'
            parts=[('.sdata.x','aw','progbits',1),('.gnu.linkonce.s.x','aw','progbits',2),('.sdata2.x','a','progbits',5),('.gnu.linkonce.s2.x','a','progbits',6),('.sbss.x','aw','nobits',0),('.scommon','aw','nobits',0),('.gnu.linkonce.sb.x','aw','nobits',0),('.sbss2.x','a','nobits',0),('.gnu.linkonce.sb2.x','a','nobits',0)]
            for name,flags,kind,value in parts:
                source+='.section '+name+',"'+flags+'",@'+kind+'\n'+('cst:\n' if name=='.sdata2.x' else '')+word+' '+str(value)+'\n'
            assembly=self.root/(prefix+'.s');assembly.write_text(source)
            obj=assembly.with_suffix('.o');self.checked([assembler,assembly,'-o',obj])
            for shared in [False,True]:
                with self.subTest(target=prefix,shared=shared):
                    for image,path in self.images([obj],['-shared'] if shared else ['-static'],'bald',linker):
                        sections=image['sections'];symbols=self.symbols(path)
                        fmt=image['endian']+('Q' if width==8 else 'I')
                        self.assertEqual(struct.unpack(fmt,sections['.data'][1][:width])[0],8)
                        self.assertEqual(sections['.sdata'][0][5],width*(4 if shared else 2))
                        self.assertEqual(sections['.sbss'][0][5],width*(5 if shared else 3))
                        self.assertEqual(list(struct.unpack(image['endian']+('Q' if width==8 else 'I')*(4 if shared else 2),sections['.sdata'][1])),[5,6,1,2] if shared else [1,2])
                        for name,_,_,_ in parts:self.assertNotIn(name,sections)
                        order=['.sdata','.sbss','.data','.bss'] if prefix.startswith('powerpc64') else ['.data','.sdata','.sbss','.bss']
                        addresses=[sections[name][0][3] for name in order]
                        self.assertEqual(addresses,sorted(addresses))
                        constant=sections['.sdata' if shared else '.sdata2']
                        self.assertEqual(struct.unpack_from(fmt,constant[1],symbols['cst']-constant[0][3])[0],5)
                        if not shared:
                            self.assertEqual(sections['.sdata2'][0][5],2*width)
                            self.assertEqual(sections['.sbss2'][0][5],2*width)
                            self.assertEqual(struct.unpack_from(fmt,sections['.data'][1],width)[0],symbols['cst'])
                        else:
                            self.assertNotIn('.sdata2',sections);self.assertNotIn('.sbss2',sections)
                            slot=sections['.data'][0][3]+width
                            relocations=[record for header,payload in sections.values() if header[1]==4 for record in struct.iter_unpack(image['endian']+('QQq' if width==8 else 'IIi'),payload) if record[0]==slot]
                            self.assertEqual(len(relocations),1)
                            self.assertEqual(relocations[0][1]>>(32 if width==8 else 8),0)
                            self.assertEqual(relocations[0][2],symbols['cst'])
                    checked.append(prefix+('/shared' if shared else '/static'))
        if not checked:self.skipTest('GNU PPC, LoongArch and SH4 reference tools unavailable')
        print('F885 cross-target cells: '+', '.join(checked),flush=True)

    def test_F886_linkonce_tls_and_relro_have_native_output_kinds(self):
        obj=self.obj('linkonce','.globl _start\n_start: ret\n.section .gnu.linkonce.td.y,"awT"\n.long 1\n.section .gnu.linkonce.tb.z,"awT",@nobits\n.zero 4\n.section .gnu.linkonce.d.rel.ro.x,"aw"\n.quad _start\n.section .gnu.linkonce.d.rel.ro.local.x,"aw"\n.quad _start\n')
        for flavor in ['bald']:
            for image,_ in self.images([obj],['-pie'],flavor):
                self.assertIn('.tdata',image['sections']);self.assertIn('.tbss',image['sections'])
                data=image['sections']['.data.rel.ro'][0]
                self.assertEqual(data[5],16)
                self.assertTrue(any(p[0]==0x6474e552 and p[3]<=data[3] and data[3]+16<=p[3]+p[6] for p in image['programs']))
                self.assertFalse(any(name.startswith('.gnu.linkonce.') for name in image['sections']))
    def test_F887_default_gnu_debuglink_discard_and_lld_control(self):
        obj=self.obj('debuglink','.globl _start\n_start: ret\n.section .gnu_debuglink,""\n.asciz "stale.debug"\n.balign 4\n.long 0x12345678\n')
        for flavor in ['ld.lld','bald']:
            for flags in [[],['-shared'],['-r']]:
                for image,path in self.images([obj],flags,flavor):self.assertEqual('.gnu_debuglink' in image['sections'],flavor=='ld.lld' or flags==['-r'],f'{flavor} {flags} {path.name}')
        for image,_ in self.images([obj],self.script('SECTIONS { .text : { *(.text) } .gnu_debuglink : { *(.gnu_debuglink) } }'),'bald'):
            self.assertIn('.gnu_debuglink',image['sections'])
    def rows(self,image,wanted):
        data=image['data'];shoff=struct.unpack_from('<Q',data,40)[0];size,count,names=struct.unpack_from('<HHH',data,58)
        headers=[struct.unpack_from('<IIQQQQIIQQ',data,shoff+i*size)for i in range(count)]
        strings=data[headers[names][4]:headers[names][4]+headers[names][5]]
        return [row for row in headers if strings[row[0]:].split(b'\0',1)[0].decode()==wanted]
    def test_F935_gnu_orphan_and_partial_sections_preserve_flag_classes(self):
        cases=[(6,1,6|0x80000000,1),(6,1,4,1),(2,8,2,1)]
        for first,kind,second,other_kind in cases:
            a=self.root/'a.o';b=self.root/'b.o'
            elf_object(a,[{'name':'.same','flags':first,'type':kind,'data':b'AAAA'}])
            elf_object(b,[{'name':'.same','flags':second,'type':other_kind,'data':b'BBBB'}])
            for image,path in self.images([a,b],['-r'],'bald'):
                rows=self.rows(image,'.same')
                self.assertEqual(sorted((row[1],row[2]&(2|0x80000000),row[5])for row in rows),sorted([(kind,first&(2|0x80000000),4),(other_kind,second&(2|0x80000000),4)]),f'{first} {second} {path.name}')
        ordinary=self.obj('ordinary-start','.section .text.startup,"ax",@progbits\n.globl main\nmain: mov $60,%eax\nxor %edi,%edi\nsyscall\n')
        excluded=self.obj('excluded-start','.section .text.startup,"axe",@progbits\n.globl main1\nmain1: ret\n')
        for image,path in self.images([ordinary,excluded],['-r'],'bald'):
            result,final=self.link('bald',[path],['-e','main'],output='final-'+path.name)
            self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
            self.assertIn('main',self.symbols(final))
            self.assertEqual(self.tool([final]).returncode,0)
        # Multiple incompatible headers in one object also exercise parallel
        # chunk indexing once the ordinary fillers cross its production cutoff.
        objects=[]
        for index,(flags,kind) in enumerate([(2,8),(2,1),(0,1)]):
            p=self.root/('parallel'+str(index)+'.o')
            rows=[{'name':'.foo','flags':flags,'type':kind,'data':b'xxxx'}]
            rows += [{'name':'.filler'+str(index)+'_'+str(i),'flags':2,'type':1,'data':b'x'}for i in range(300)]
            elf_object(p,rows);objects.append(p)
        for image,_ in self.images(objects,[],'bald'):
            self.assertEqual(sorted((r[1],r[2]&2,r[5])for r in self.rows(image,'.foo')),[(1,0,4),(1,2,4),(8,2,4)])

    def test_F932_magic_script_sections_do_not_load_headers(self):
        obj=self.obj('magic','.globl _start\n_start: ret\n')
        for flavor in ['ld.lld','bald']:
            for magic in ['-N','-n']:
                for text in ['SECTIONS { . = 0x1000; .text : AT(0x200) { *(.text) } }','SECTIONS { . = 0x1200; .text : { *(.text) } }']:
                    for image,_ in self.images([obj],[magic,*self.script(text)],flavor):
                        loads=[p for p in image['programs'] if p[0]==1]
                        self.assertEqual(len(loads),1)
                        self.assertGreater(loads[0][2],0)
                        self.assertEqual(loads[0][3],image['sections']['.text'][0][3])
                        self.assertEqual(loads[0][4],0x200 if 'AT' in text else 0x1200)
    def test_F861_page_sharing_maps_identical_file_page(self):
        obj=self.obj('sharing','.section .ro2,"a"\n.long 1\n.data\n.quad 2\n')
        for flavor in ['ld.lld','bald']:
            for image,_ in self.images([obj],['-shared','--section-start=.ro2=0x800'],flavor):
                self.assertEqual(image['sections']['.ro2'][1],struct.pack('<I',1))
                self.assertEqual(image['sections']['.data'][1],struct.pack('<Q',2))
                loads=[p for p in image['programs'] if p[0]==1]
                for low,high in zip(loads,loads[1:]):
                    if high[3]&~0xfff < (low[3]+low[6]+0xfff)&~0xfff:
                        self.assertEqual((low[2]-low[3])&0xffffffffffffffff,(high[2]-high[3])&0xffffffffffffffff)

if __name__=='__main__':unittest.main()
