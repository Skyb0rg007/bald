#!/usr/bin/env python3
"""Frozen oldest50 architecture/resolution contracts, using independent ELF readers."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_object

Audit.binary = Path(sys.argv.pop(1)).resolve()


def got_addresses(image):
    header,code=image['sections']['.text']
    first,second,literal=struct.unpack_from('<III',code)
    def signed(value,bits): return value-(1<<bits) if value&(1<<(bits-1)) else value
    if first==0xd503201f and second&0x9f000000==0x10000000:
        pair=header[3]+4+signed(((second>>29)&3)|(((second>>5)&0x7ffff)<<2),21)
    else:
        pair=(header[3]&~4095)+(signed(((first>>29)&3)|(((first>>5)&0x7ffff)<<2),21)<<12)+(((second>>10)&0xfff)*8)
    return [pair,header[3]+8+(signed((literal>>5)&0x7ffff,19)<<2)], first==0xd503201f


class Architecture(Audit):
    def frame_records(self,path):
        section=elf(path)['sections'].get('.eh_frame')
        if section is None: return 0
        data=section[1];at=0;count=0
        while at+8<=len(data):
            size,identity=struct.unpack_from('<II',data,at)
            if not size:break
            self.assertGreaterEqual(size,4)
            self.assertLessEqual(at+4+size,len(data))
            count+=identity!=0;at+=4+size
        return count

    def fde_object(self,name,kind,machine=62,bits=64,rtype=2):
        cie=struct.pack('<II',16,0)+b'\1zR\0\1\x78\x10\1\x1b'+bytes(3)
        fde=struct.pack('<IIii',16,24,0,1)+bytes(4)
        symbols=[{'name':'_start','section':'.text','type':2}]
        symbol={'name':'target','type':2,'section':'.text' if kind=='valid' else 0}
        if kind=='weak':symbol['binding']=2
        if kind=='absolute':symbol.update(section=0xfff1,value=0x1234)
        symbols.append(symbol)
        index=0 if kind=='null' else 2
        info=(index<<32)|rtype if bits==64 else (index<<8)|rtype
        relocation=struct.pack('<QQq' if bits==64 else '<IIi',28,info,0)
        sections=[{'name':'.text','type':1,'flags':6,'data':b'\xc3'*8},
                  {'name':'.eh_frame','type':1,'flags':2,'align':4,'data':cie+fde+bytes(4)},
                  {'name':'.rela.eh_frame','type':4,'align':bits//8,'entsize':24 if bits==64 else 12,
                   'link':'.symtab','info':'.eh_frame','data':b'' if kind=='none' else relocation}]
        return elf_object(self.root/(name+'.o'),sections,symbols,bits=bits,machine=machine,flags=0x43 if machine==258 else 0)

    def test_f522_gnu_pic_converts_absolute_fde_schemas_without_text_relocations(self):
        for big,machine,rtype in [(False,62,1),(True,183,257)]:
            endian='>' if big else '<'
            for explicit in [False,True]:
                body=bytes(4)+b'\1'+(b'zR\0' if explicit else b'\0')+b'\1\x78\x10'+(b'\1\0' if explicit else b'')+b'\x0c\7\10\x90\1'
                body+=bytes((-len(body)-4)%4);cie=struct.pack(endian+'I',len(body))+body
                # One set_loc relocation follows the initial-location and
                # range fields, so both schema conversion and moved CFI are read.
                body=struct.pack(endian+'IQQ',len(cie)+4,0,8)+(b'\0' if explicit else b'')+b'\1'+bytes(8)+b'\x0e\x10'
                body+=bytes((-len(body)-4)%4);fde=struct.pack(endian+'I',len(body))+body
                pointer=len(cie)+8+16+int(explicit)+1
                relas=struct.pack(endian+'QQq',len(cie)+8,(1<<32)|rtype,0)+struct.pack(endian+'QQq',pointer,(1<<32)|rtype,1)
                obj=elf_object(self.root/'absolute-frames.o',[
                    {'name':'.text','type':1,'flags':6,'data':b'\xc3'*16},
                    {'name':'.eh_frame','type':1,'flags':2,'align':8,'data':cie+fde+bytes(4)},
                    {'name':'.rela.eh_frame','type':4,'align':8,'entsize':24,'link':'.symtab','info':'.eh_frame','data':relas}],
                    [{'name':'_start','section':'.text','type':2,'visibility':2}],big=big,machine=machine)
                for mode in [[],['-pie'],['-shared']]:
                    flags=[*mode,'--eh-frame-hdr','--emit-relocs',*(['--no-ld-generated-unwind-info'] if not big else [])]
                    for reference in [False,True]:
                        if reference and big:
                            path=self.root/'be-absolute-reference';result=self.tool(['aarch64-linux-gnu-ld','-EB',*flags,obj,'-o',path])
                        else:result,path=self.link('bald',[obj],flags,reference=reference,warm=not reference)
                        self.assertEqual(result.returncode,0,(big,explicit,mode,result.stderr))
                        image=elf(path);eh,data=image['sections']['.eh_frame'];hdr,table=image['sections']['.eh_frame_hdr']
                        size=struct.unpack_from(endian+'I',data)[0]+4
                        entry=size
                        # Read the CIE encoding through readelf as a second,
                        # independent parser; actual target/range are read here.
                        report=self.tool(['readelf','-wf',path]);self.assertEqual(report.returncode,0,report.stderr)
                        if mode or explicit:self.assertIn(b'Augmentation data:     '+(b'1c' if mode else b'00'),report.stdout)
                        else:self.assertIn(b'Augmentation:          \"\"',report.stdout)
                        raw,extent=struct.unpack_from(endian+'qQ',data,entry+8)
                        pc=eh[3]+entry+8+raw if mode else raw
                        self.assertEqual((pc,extent),(image['sections']['.text'][0][3],8))
                        start=entry+24+(int(explicit) if not mode else 1)
                        # BFD 2.42/2.44 adjusts set_loc before inserting the
                        # implicit FDE augmentation length and overwrites its
                        # opcode. Keep the candidate's stronger valid-CFI proof.
                        if not (reference and not explicit and mode):
                            self.assertEqual(data[start],1,(big,explicit,mode,reference,data.hex(),entry,start))
                            setloc=struct.unpack_from(endian+'q',data,start+1)[0]
                            self.assertEqual((eh[3]+start+1+setloc) if mode else setloc,pc+1)
                        self.assertEqual(struct.unpack_from(endian+'I',table,8)[0],1)
                        if mode:
                            if not reference and '.dynamic' in image['sections']:
                                self.assertNotIn(22,[tag for tag,value in struct.iter_unpack(endian+'QQ',image['sections']['.dynamic'][1])])
                            for name,(section,rows) in image['sections'].items():
                                if name.startswith('.rela'):
                                    self.assertNotIn(rtype,[info&0xffffffff for off,info,add in struct.iter_unpack(endian+'QQq',rows)])
                        if not reference:
                            retained,path=self.link('bald',[obj],flags,warm=True);self.assertEqual(retained.returncode,0,retained.stderr)
                            fresh,cold=self.link('bald',[obj],[*flags,'--incremental'],output='absolute-fresh')
                            self.assertEqual(fresh.returncode,0,fresh.stderr);self.assertEqual(path.read_bytes(),cold.read_bytes())
                    # LLD preserves the absolute form for static output and
                    # keeps its specified diagnostic for position independence.
                    for reference in [False,True]:
                        result,path=self.link('ld.lld',[obj],mode,reference=reference)
                        self.assertEqual(result.returncode==0,not mode,(mode,result.stderr))
                # A partial link does not change the input CIE/FDE schema.
                result,path=self.link('bald',[obj],['-r'])
                self.assertEqual(result.returncode,0,result.stderr)
                partial=elf(path);rows=partial['sections']['.rela.eh_frame'][1]
                self.assertEqual([info&0xffffffff for off,info,add in struct.iter_unpack(endian+'QQq',rows)],[rtype,rtype])
                report=self.tool(['readelf','-wf',path]);self.assertNotIn(b'Augmentation data:     1c',report.stdout)

    def test_f522_converted_frames_unwind_at_runtime_and_recover_after_cfi_edit(self):
        code=self.obj('absolute-runtime',r"""
.text
.globl _start,foo,foo_end
_start:call foo
mov seen(%rip),%edi
mov $60,%eax
syscall
foo:push %rbp
mov %rsp,%rbp
call trace
leave
ret
foo_end:
.section .eh_frame,"a",@progbits
.Lcie:.long .Lcie_end-.-4
.long 0
.byte 1
.asciz "zR"
.uleb128 1
.sleb128 -8
.byte 16,1,0
.byte 0x0c,7,8,0x90,1
.balign 4
.Lcie_end:
.Lfde:.long .Lfde_end-.-4
.long .-.Lcie
.quad foo
.quad foo_end-foo
.uleb128 0
.byte 0x41,0x0e,16,0x86,2,0x43,0x0d,6
.balign 4
.Lfde_end:
.long 0
""")
        source=r"""#include <unwind.h>
extern char foo[],foo_end[]; int seen;
static _Unwind_Reason_Code visit(struct _Unwind_Context *c,void *p) {
  (void)p;unsigned long ip=_Unwind_GetIP(c);
  if(ip>(unsigned long)foo && ip<=(unsigned long)foo_end){seen=7;return _URC_END_OF_STACK;}
  return _URC_NO_REASON;
}
void trace(void){_Unwind_Backtrace(visit,0);}
"""
        trace=self.obj('trace-runtime',source,flags=['-x','c','-O2','-fPIC','-fno-stack-protector'])
        library=Path(self.checked(['gcc','-print-file-name=libgcc_s.so.1']).decode().strip())
        flags=['-pie','--eh-frame-hdr','--no-ld-generated-unwind-info','--dynamic-linker=/lib64/ld-linux-x86-64.so.2']
        for reference in [False,True]:
            result,path=self.link('bald',[code,trace,library],flags,reference=reference,warm=not reference)
            self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(self.tool([path]).returncode,7)
        # An equal-size CFA body edit must preserve converted fields or take a
        # full rewrite. The raw-absolute CFI must never overwrite a pcrel image.
        data=bytearray(code.read_bytes());section=elf(code)['sections']['.eh_frame'][0]
        offset=data.find(bytes([0x41,0x0e,16,0x86,2,0x43,0x0d,6]),section[4],section[4]+section[5])
        self.assertGreater(offset,0);data[offset]=0x42;code.write_bytes(data)
        retained,path=self.link('bald',[code,trace,library],flags,warm=True)
        self.assertEqual(retained.returncode,0,retained.stderr);self.assertEqual(self.tool([path]).returncode,7)
        fresh,cold=self.link('bald',[code,trace,library],[*flags,'--incremental'],output='absolute-runtime-fresh')
        self.assertEqual(fresh.returncode,0,fresh.stderr);self.assertEqual(path.read_bytes(),cold.read_bytes())

    def test_f522_ppc64_initial_locations_are_distinct_from_personality_indirection(self):
        for big in [False,True]:
            endian='>' if big else '<'
            body=bytes(4)+b'\1zR\0\4\x78\x41\1\0'+bytes(3)
            cie=struct.pack(endian+'I',len(body))+body
            fde=struct.pack(endian+'IIQQ',24,len(cie)+4,0,8)+bytes(4)
            obj=elf_object(self.root/'ppc-absolute.o',[
                {'name':'.text','type':1,'flags':6,'data':struct.pack(endian+'II',0x60000000,0x4e800020)},
                {'name':'.eh_frame','type':1,'flags':2,'align':8,'data':cie+fde+bytes(4)},
                {'name':'.rela.eh_frame','type':4,'align':8,'entsize':24,'link':'.symtab','info':'.eh_frame',
                 'data':struct.pack(endian+'QQq',len(cie)+8,(1<<32)|38,0)}],
                [{'name':'_start','section':'.text','type':2,'visibility':2}],big=big,machine=21,flags=2)
            flags=['-pie','--eh-frame-hdr']
            reference=self.root/'ppc-reference'
            result=self.tool(['powerpc64-linux-gnu-ld' if big else 'powerpc64le-linux-gnu-ld',*flags,obj,'-o',reference])
            self.assertEqual(result.returncode,0,result.stderr)
            for target in ['bald','reference']:
                if target=='bald':
                    result,path=self.link('bald',[obj],flags,warm=True)
                    self.assertEqual(result.returncode,0,result.stderr)
                else:path=reference
                image=elf(path);header,data=image['sections']['.eh_frame']
                entry=struct.unpack_from(endian+'I',data)[0]+4
                offset,extent=struct.unpack_from(endian+'qQ',data,entry+8)
                self.assertEqual((header[3]+entry+8+offset,extent),(image['sections']['.text'][0][3],8))
                self.assertEqual(struct.unpack_from(endian+'I',image['sections']['.eh_frame_hdr'][1],8)[0],1)
                if target=='bald':
                    fresh,cold=self.link('bald',[obj],[*flags,'--incremental'],output='ppc-absolute-fresh')
                    self.assertEqual(fresh.returncode,0,fresh.stderr);self.assertEqual(path.read_bytes(),cold.read_bytes())
            # Keep LLD's rejection; only the GNU schema conversion changes
            # the semantic role of this ADDR64 field to direct PC-relative.
            for reference in [False,True]:
                result,path=self.link('ld.lld',[obj],flags,reference=reference)
                self.assertNotEqual(result.returncode,0,result.stderr)

    def test_f524_gnu_stabs_strings_and_chunk_headers_survive_final_and_partial_links(self):
        def source(file,function):
            return '.stabs "'+file+'",100,0,0,.L0\n.text\n.L0:\n.globl '+function+'\n'+function+':ret\n.stabs "'+function+':F1",36,0,0,'+function+'\n.stabs "shared:t1",128,0,0,0\n'
        first=self.obj('stabs-a',source('a.c','f'),flags=['-fno-integrated-as']);second=self.obj('stabs-b',source('b.c','g'),flags=['-fno-integrated-as'])
        def names(path):
            image=elf(path);sections=image['sections'];header,records=sections['.stab'];sh,strings=sections['.stabstr']
            section_names=list(sections)
            self.assertEqual((header[6],header[9],sh[1]),(section_names.index('.stabstr'),12,3))
            base=0;size=0;result=[]
            self.assertEqual(len(records)%12,0)
            for index,kind,other,desc,value in struct.iter_unpack(image['endian']+'IBBHI',records):
                if kind==0:
                    base+=size;size=value
                    self.assertLessEqual(base+size,len(strings))
                else:
                    self.assertLess(index,size)
                    name=strings[base+index:base+size].split(b'\0',1)[0]
                    result.append((kind,name))
            return result
        expected=[(100,b'a.c'),(36,b'f:F1'),(128,b'shared:t1'),(100,b'b.c'),(36,b'g:F1'),(128,b'shared:t1')]
        for partial in [False,True]:
            flags=['-r'] if partial else ['-e','f']
            for reference in [False,True]:
                result,path=self.link('bald',[first,second],flags,reference=reference,warm=not reference)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertEqual(names(path),expected)
                dump=self.tool(['objdump','-G',path]);self.assertEqual(dump.returncode,0,dump.stderr)
                for name in [b'a.c',b'b.c',b'f:F1',b'g:F1']:self.assertIn(name,dump.stdout)
                if partial:
                    linked,final=self.link('bald',[path],['-e','f'],reference=reference,output='stabs-relinked')
                    self.assertEqual(linked.returncode,0,linked.stderr);self.assertEqual(names(final),expected)
                if not reference:
                    retained,path=self.link('bald',[first,second],flags,warm=True)
                    self.assertEqual(retained.returncode,0,retained.stderr)
                    fresh,cold=self.link('bald',[first,second],[*flags,'--incremental'],output='stabs-fresh')
                    self.assertEqual(fresh.returncode,0,fresh.stderr);self.assertEqual(path.read_bytes(),cold.read_bytes())
        for flavor in ['bald','ld.lld']:
            for reference in [False,True]:
                result,path=self.link(flavor,[first,second],['-e','f','--strip-debug'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                self.assertNotIn('.stabstr',elf(path)['sections'])
        # Independent big-endian records exercise chunk lengths and n_strx;
        # no host-endian reinterpretation is allowed in the preservation path.
        strings=b'\0be.c\0'
        records=struct.pack('>IBBHI',0,0,0,1,len(strings))+struct.pack('>IBBHI',1,100,0,0,0)
        obj=elf_object(self.root/'stabs-be.o',[
            {'name':'.text','type':1,'flags':6,'data':bytes(4)},
            {'name':'.stab','type':1,'align':4,'entsize':12,'data':records},
            {'name':'.stabstr','type':3,'data':strings}],
            [{'name':'_start','section':'.text'}],big=True,machine=183)
        for partial in [False,True]:
            flags=['-r'] if partial else []
            result,path=self.link('bald',[obj],flags)
            self.assertEqual(result.returncode,0,result.stderr);self.assertEqual(names(path),[(100,b'be.c')])
            reference=self.root/'stabs-be-reference'
            oracle=self.tool(['aarch64-linux-gnu-ld','-EB',*flags,obj,'-o',reference])
            self.assertEqual(oracle.returncode,0,oracle.stderr);self.assertEqual(names(reference),[(100,b'be.c')])

    def test_f531_weak_and_comdat_ownership_follow_actual_archive_arrival(self):
        start=self.obj('arrival-start','.text\n.globl _start\n.weak f\n_start:call f\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        demand=self.obj('arrival-demand','.data\n.quad X\n')
        for grouped in [False,True]:
            section='.section .text.f,"axG",@progbits,sig,comdat' if grouped else '.text'
            def weak_source(value,member=False):
                return section+'\n.weak f\n.type f,@function\nf:mov $'+str(value)+',%eax\nret\n'+('.data\n.globl X\nX:.quad 0\n' if member else '')
            member=self.obj('arrival-member',weak_source(21,True))
            regular=self.obj('arrival-regular',weak_source(42))
            archive=self.root/'arrival.a';self.checked(['ar','rcs',archive,member])
            cases=[([archive,regular,demand],[],42),([demand,archive,regular],[],21),
                   ([regular,archive,demand],[],42),([archive,regular],['-u','X'],21),
                   ([archive,regular],['--require-defined=X'],21),
                   ([archive,regular,demand],['--start-group'],None)]
            # Group delimiters enclose the archive and its late referrer.
            cases[-1]=(['--start-group',archive,regular,demand,'--end-group'],[],42)
            for objects,flags,expected in cases:
                for flavor in ['bald','ld.lld']:
                    if flavor=='ld.lld' and '--require-defined=X' in flags: continue
                    selected=objects if flavor=='ld.lld' or '--start-group' in objects else ['--start-group',*objects,'--end-group']
                    for reference in [False,True]:
                        result,path=self.link(flavor,[start,*selected],flags,reference=reference,warm=not reference)
                        self.assertEqual(result.returncode,0,result.stderr)
                        self.assertEqual(self.tool([path]).returncode,expected,(grouped,objects,flags,flavor,reference))
                        report=('--why-extract=' if flavor=='ld.lld' else '-Map=')+str(self.root/'arrival-report')
                        reported,reported_path=self.link(flavor,[start,*selected],[*flags,report],reference=reference,output='arrival-reported')
                        self.assertEqual(reported.returncode,0,reported.stderr)
                        self.assertEqual(self.tool([reported_path]).returncode,expected,(grouped,objects,flags,flavor,reference,'reported'))
                        if not reference:
                            retained,_=self.link(flavor,[start,*selected],flags,warm=True)
                            self.assertEqual(retained.returncode,0,retained.stderr)
                            self.assertEqual(self.tool([path]).returncode,expected)
                            fresh,cold=self.link(flavor,[start,*selected],[*flags,'--incremental'],output='arrival-fresh')
                            self.assertEqual(fresh.returncode,0,fresh.stderr)
                            self.assertEqual(path.read_bytes(),cold.read_bytes())
            for objects,flavors in [([start,'--start-lib',member,'--end-lib',regular,demand],['ld.lld']),
                                    ([start,'--whole-archive',archive,'--no-whole-archive',regular],['bald','ld.lld'])]:
                for flavor in flavors:
                    expected=42 if '--start-lib' in objects else 21
                    for reference in [False,True]:
                        result,path=self.link(flavor,objects,reference=reference)
                        self.assertEqual(result.returncode,0,result.stderr)
                        self.assertEqual(self.tool([path]).returncode,expected,(grouped,objects,flavor,reference))
            # Same-symbol edit reuses archive selection metadata; ownership
            # must survive its serialized complete chronology proof.
            for flavor in ['bald','ld.lld']:
                objects=[start,archive,regular,demand] if flavor=='ld.lld' else [start,'--start-group',archive,regular,demand,'--end-group']
                prime,path=self.link(flavor,objects,warm=True)
                self.assertEqual(prime.returncode,0,prime.stderr)
                regular=self.obj('arrival-regular',weak_source(43))
                changed,path=self.link(flavor,objects,warm=True)
                self.assertEqual(changed.returncode,0,changed.stderr)
                self.assertEqual(self.tool([path]).returncode,43)
                fresh,cold=self.link(flavor,objects,['--incremental'],output='arrival-changed-fresh')
                self.assertEqual(fresh.returncode,0,fresh.stderr)
                self.assertEqual(path.read_bytes(),cold.read_bytes())
                regular=self.obj('arrival-regular',weak_source(42))

    def test_f529_eh_header_deduplicates_stably_and_gnu_rejects_overlap(self):
        for duplicate in [False,True]:
            cie=struct.pack('<II',16,0)+b'\1zR\0\1\x78\x10\1\x1b'+bytes(3)
            first=struct.pack('<IIii',16,24,0,1)+bytes([0,0x0e,8,0])
            second=struct.pack('<IIii',16,44,0,1)+bytes([0,0x0e,16,0])
            relocs=struct.pack('<QQq',28,(1<<32)|2,0)+struct.pack('<QQq',48,(1<<32)|2,0 if duplicate else 1)
            obj=elf_object(self.root/'duplicates.o',[
                {'name':'.text','type':1,'flags':6,'data':b'\xc3'*8},
                {'name':'.eh_frame','type':1,'flags':2,'align':4,'data':cie+first+second+bytes(4)},
                {'name':'.rela.eh_frame','type':4,'link':'.symtab','info':'.eh_frame','align':8,'entsize':24,'data':relocs}],
                [{'name':'_start','type':2,'section':'.text'}])
            for flavor in ['bald','ld.lld']:
                for reference in [False,True]:
                    result,path=self.link(flavor,[obj],['--eh-frame-hdr'],reference=reference)
                    if duplicate and flavor=='bald':
                        self.assertNotEqual(result.returncode,0,result.stderr)
                        self.assertIn(b'overlap',result.stderr.lower())
                        continue
                    self.assertEqual(result.returncode,0,result.stderr)
                    image=elf(path);h,data=image['sections']['.eh_frame_hdr'];eh,records=image['sections']['.eh_frame']
                    count=struct.unpack_from('<I',data,8)[0]
                    self.assertEqual((count,len(data)),(1,20) if duplicate else (2,28))
                    self.assertEqual(self.frame_records(path),2)
                    # The first input FDE remains the header's representative.
                    address=h[3]+struct.unpack_from('<i',data,16)[0]
                    self.assertEqual(address,eh[3]+struct.unpack_from('<I',records)[0]+4)

    def test_f528_fdes_need_a_live_resolved_section_and_null_symbols_are_dead(self):
        for kind in ['valid','weak','absolute','none','cross-file']:
            obj=self.fde_object('frames-'+kind,kind)
            other=[self.obj('target-definition','.text\n.globl target\ntarget:ret\n')] if kind=='cross-file' else []
            for flavor in ['bald','ld.lld']:
                for reference in [False,True]:
                    result,path=self.link(flavor,[obj,*other],['--eh-frame-hdr'],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(self.frame_records(path),int(flavor=='bald' or kind in ['valid','cross-file']),(kind,flavor,reference))
                    if flavor=='bald' and kind=='none':
                        section=elf(path)['sections'].get('.eh_frame_hdr')
                        if section is not None:self.assertEqual(section[1][3],0xff,(kind,flavor,reference,result.stderr))
        obj=self.fde_object('global-gc','cross-file')
        target=self.obj('global-gc-target','.text\n.globl target\ntarget:ret\n')
        for flavor in ['bald','ld.lld']:
            for roots in [[],['-u','target']]:
                for reference in [False,True]:
                    result,path=self.link(flavor,[obj,target],['--eh-frame-hdr','--gc-sections',*roots],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(self.frame_records(path),int(flavor=='bald' or bool(roots)),(flavor,roots,reference))
                    if flavor=='bald':
                        self.assertEqual(elf(path)['sections']['.eh_frame_hdr'][1][2:4],b'\xff\xff')
        for machine,bits,rtype in [(62,64,2),(243,32,57),(258,64,99)]:
            obj=self.fde_object('null-fde','null',machine,bits,rtype)
            for flavor in ['bald','ld.lld']:
                for reference in [False,True]:
                    if reference and flavor=='bald' and machine!=62:
                        path=self.root/'null-reference'
                        command=['riscv64-linux-gnu-ld','-m','elf32lriscv'] if machine==243 else ['loongarch64-linux-gnu-ld']
                        result=self.tool([*command,'--eh-frame-hdr',obj,'-o',path])
                    else: result,path=self.link(flavor,[obj],['--eh-frame-hdr'],reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(self.frame_records(path),0,(machine,flavor,reference))

    def test_f629_gnu_eh_frame_header_symbol_is_local_and_conditional(self):
        for weak in [False,True]:
            for frames in [False,True]:
                source=('.globl _start\n_start:\n'+('.cfi_startproc\n' if frames else '')+'ret\n'+
                        ('.cfi_endproc\n' if frames else '')+('.weak __GNU_EH_FRAME_HDR\n' if weak else '')+
                        '.data\n.quad __GNU_EH_FRAME_HDR\n')
                obj=self.obj('header-symbol',source)
                for flavor in ['bald','ld.lld']:
                    for header in [False,True]:
                        flags=['--eh-frame-hdr' if header else '--no-eh-frame-hdr']
                        defined=frames and header and flavor=='bald'
                        for reference in [False,True]:
                            result,path=self.link(flavor,[obj],flags,reference=reference)
                            self.assertEqual(result.returncode==0,defined or weak,(weak,frames,flavor,header,result.stderr))
                            if result.returncode: continue
                            image=elf(path);_,data=image['sections']['.data']
                            actual=struct.unpack_from('<Q',data)[0]
                            if defined:
                                self.assertEqual(actual,image['sections']['.eh_frame_hdr'][0][3])
                                _,records=image['sections']['.symtab'];_,names=image['sections']['.strtab']
                                chosen=[struct.unpack_from('<IBBHQQ',records,i) for i in range(0,len(records),24)
                                        if names[struct.unpack_from('<I',records,i)[0]:].split(b'\0',1)[0]==b'__GNU_EH_FRAME_HDR']
                                self.assertEqual(len(chosen),1)
                                self.assertEqual((chosen[0][1],chosen[0][4]),(0,actual))
                            else: self.assertEqual(actual,0)

    def test_f534_dso_common_upgrade_and_later_weak_definition(self):
        common=self.obj('common','.comm s1,8,8\n')
        start=self.obj('common-start','.text\n.globl _start\n_start:mov s1(%rip),%edi\nmov $60,%eax\nsyscall\n')
        provider=self.obj('provider','.data\n.globl s1\n.type s1,@object\n.size s1,8\ns1:.quad 21\n')
        archive=self.root/'provider.a';self.checked(['ar','rcs',archive,provider])
        libraries={}
        for kind in ['bss','weak','initialized']:
            source=('.weak s1\n' if kind=='weak' else '.globl s1\n')+\
                   '.type s1,@object\n.size s1,8\n'+('.bss\ns1:.zero 8\n' if kind=='bss' else '.data\ns1:.quad 1\n')
            obj=self.obj('dso-'+kind,source)
            output=self.root/('lib'+kind+'.so')
            self.checked(['ld','-shared',obj,'-soname',output.name,'-o',output])
            libraries[kind]=output
        flags=['-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
        for kind,library in libraries.items():
            for inputs in [[library,common,archive],[common,library,archive]]:
                for reference in [False,True]:
                    result,path=self.link('bald',[start,*inputs],flags,reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(self.tool([path]).returncode,1 if kind=='initialized' else 21,(kind,inputs,reference))
        weak=self.obj('later-weak','.data\n.weak s1\n.type s1,@object\n.size s1,8\ns1:.quad 42\n.globl X\nX:.quad 0\n')
        weak_archive=self.root/'weak.a';self.checked(['ar','rcs',weak_archive,weak])
        demand=self.obj('weak-demand','.data\n.quad X\n')
        for tail in [[weak],[demand,weak_archive]]:
            for inputs in [[libraries['initialized'],common,*tail],[common,libraries['initialized'],*tail],[common,*tail]]:
                expected=42 if libraries['initialized'] in inputs else 0
                for reference in [False,True]:
                    result,path=self.link('bald',[start,*inputs],flags,reference=reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(self.tool([path]).returncode,expected,(inputs,reference))

    def test_f534_contextual_providers_as_needed_and_late_archive_events(self):
        common=self.obj('context-common','.comm s1,8,8\n')
        weak=self.obj('context-weak','.data\n.weak s1\n.type s1,@object\n.size s1,8\ns1:.quad 42\n.globl X\nX:.quad 0\n')
        start=self.obj('context-start','.text\n.globl _start\n.weak s1\n_start:mov s1(%rip),%edi\nmov $60,%eax\nsyscall\n')
        libs={}
        for name,value in [('bss',0),('weak',11),('init',1),('second',2)]:
            source=('.weak s1\n' if name=='weak' else '.globl s1\n')+'.type s1,@object\n.size s1,8\n'
            source+=('.bss\ns1:.zero 8\n' if name=='bss' else '.data\ns1:.quad '+str(value)+'\n')
            obj=self.obj('context-provider-'+name,source)
            lib=self.root/('libcontext-'+name+'.so')
            self.checked(['ld','-shared',obj,'-soname',lib.name,'-o',lib]);libs[name]=lib
        flags=['-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
        def needed(path):
            image=elf(path);sections=image['sections']
            if '.dynamic' not in sections:return []
            names=sections['.dynstr'][1];data=sections['.dynamic'][1]
            return [names[value:].split(b'\0',1)[0] for tag,value in struct.iter_unpack('<QQ',data) if tag==1]
        # The first runtime provider differs from the later provider that can
        # change COMMON's binding. Do not collapse their identities or sort
        # archive members after all regular files.
        cases=[]
        for first,last in [('weak','init'),('bss','init'),('init','weak'),('init','bss'),('init','second')]:
            for inputs in [[common,libs[first],libs[last]], [libs[first],common,libs[last]],
                           [libs[first],libs[last],common], [common,libs[first],libs[last],weak],
                           [libs[first],libs[last],common,weak], [libs[first],weak,libs[last],common]]:
                cases.append((inputs,[]))
        cases += [([libs['weak'],common],[]),([common,libs['weak']],[]),
                  ([libs['init'],common,weak],['--as-needed']),
                  ([common,libs['init'],weak],['--as-needed']),
                  ([weak,libs['init'],common],['--as-needed']),
                  ([common,libs['weak'],libs['bss']],['--as-needed'])]
        # Earlier ignored providers retain possible copy provenance, not a
        # second load event at COMMON. A later hidden weak may localize that
        # copy, whereas an ordinary weak must continue to lose to COMMON.
        hidden=self.obj('context-hidden-weak','.data\n.weak s1\n.hidden s1\n.type s1,@object\n.size s1,8\ns1:.quad 42\n')
        for first in ['weak','bss']:
            cases += [([libs[first],libs['init'],common,hidden],[]),
                      ([libs[first],libs['init'],hidden,common],[])]
        archive=self.root/'context-weak.a';self.checked(['ar','rcs',archive,weak])
        demand=self.obj('context-demand','.data\n.quad X\n')
        late=[libs['init'],'--start-group',archive,common,demand,'--end-group']
        cases += [(late,[]),(late,['--as-needed']),(late,['-u','X']),
                  ([libs['init'],'--whole-archive',archive,'--no-whole-archive',common],[])]
        for inputs,options in cases:
            objects=[*inputs,start]
            oracle,reference=self.link('bald',objects,[*flags,*options],reference=True,output='context-reference')
            self.assertEqual(oracle.returncode,0,(inputs,options,oracle.stderr))
            expected=self.tool([reference]).returncode;providers=needed(reference)
            result,path=self.link('bald',objects,[*flags,*options],warm=True)
            self.assertEqual(result.returncode,0,(inputs,options,result.stderr))
            self.assertEqual((self.tool([path]).returncode,needed(path)),(expected,providers),(inputs,options))
            retained,path=self.link('bald',objects,[*flags,*options],warm=True)
            self.assertEqual(retained.returncode,0,retained.stderr)
            self.assertEqual((self.tool([path]).returncode,needed(path)),(expected,providers))
            fresh,cold=self.link('bald',objects,[*flags,*options,'--incremental'],output='context-fresh')
            self.assertEqual(fresh.returncode,0,fresh.stderr)
            self.assertEqual(path.read_bytes(),cold.read_bytes())
        # Hidden regular weak definitions localize an inherited COMMON copy
        # even when its first dynamic provider was itself weak. Ordinary weak
        # definitions clear that copy provenance while COMMON still wins.
        for mode in [[],['-pie']]:
            for native,expected in [(weak,0),(hidden,42)]:
                objects=[libs['weak'],common,native,start]
                options=[*mode,'--dynamic-linker=/lib64/ld-linux-x86-64.so.2','-rpath',str(self.root)]
                oracle,reference=self.link('bald',objects,options,reference=True,output='weak-copy-reference')
                self.assertEqual(oracle.returncode,0,oracle.stderr)
                self.assertEqual(self.tool([reference]).returncode,expected)
                path,_=self.compare('bald',objects,options)
                self.assertEqual((self.tool([path]).returncode,needed(path)),(expected,needed(reference)))
                path,route=self.compare('bald',objects,options)
                self.assertIn('null-link:',route)
                self.assertEqual(self.tool([path]).returncode,expected)
        # LLD deliberately keeps the regular COMMON despite initialized DSOs.
        for reference in [False,True]:
            result,path=self.link('ld.lld',[libs['init'],common,weak,start],flags,reference=reference)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(self.tool([path]).returncode,0)

    def test_f526_only_debug_or_explicit_sections_use_lld_tombstones(self):
        source=('.text\n.globl _start\n_start:call one\ncall two\nret\n'
                '.section .text.one,"ax",@progbits\none:ret\n'
                '.section .text.two,"ax",@progbits\ntwo:ret\n'
                '.section .text.dead,"ax",@progbits\ndead:ret\n')
        for name in ['.foo','.stab','.debug_info']:
            source+='.section '+name+',"",@progbits\n.quad dead+7,one+9,two+11\n'
        obj=self.obj('tombstones',source)
        for flags in [['--gc-sections','--icf=all'],['--gc-sections','--icf=all','-z','dead-reloc-in-nonalloc=.foo=42']]:
            result,path=self.link('ld.lld',[obj],flags,warm=True)
            reference,other=self.link('ld.lld',[obj],flags,reference=True,output='tombstone-reference')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(reference.returncode,0,reference.stderr)
            image=elf(path);oracle=elf(other)
            # VMAs differ, so compare addend-preserving alias relationships.
            for output in [image,oracle]:
                words={name:struct.unpack('<QQQ',output['sections'][name][1]) for name in ['.foo','.stab','.debug_info']}
                self.assertEqual(words['.stab'][0],7)
                self.assertEqual(words['.stab'][2]-words['.stab'][1],2)
                self.assertEqual(words['.debug_info'][0],0)
                self.assertIn(0,words['.debug_info'][1:])
                if len(flags)==2:
                    self.assertEqual(words['.foo'],words['.stab'])
                else:
                    self.assertEqual(words['.foo'][0],42)
                    self.assertIn(42,words['.foo'][1:])
            fresh,cold=self.link('ld.lld',[obj],[*flags,'--incremental'],output='tombstone-fresh')
            self.assertEqual(fresh.returncode,0,fresh.stderr)
            self.assertEqual(path.read_bytes(),cold.read_bytes())

    def test_f628_local_ifunc_direct_pointer_uses_canonical_iplt_in_lld(self):
        for bits in [64]:
            for global_symbol in [False,True]:
                resolver=('leaq impl(%rip),%rax\nret' if bits==64 else 'mov $impl,%eax\nret')
                source=('.text\n.globl _start\n_start: ret\n'+('.globl choose\n.hidden choose\n' if global_symbol else '')+
                        '.type choose,@gnu_indirect_function\nchoose:'+resolver+'\nimpl:ret\n'
                        '.section .rodata,"a",@progbits\npc_reference:.long choose-.\n'
                        '.data\npointer:'+('.quad' if bits==64 else '.long')+' choose\n')
                obj=self.obj('local-ifunc',source,'x86_64-linux-gnu' if bits==64 else 'i386-linux-gnu')
                for flavor in ['bald','ld.lld']:
                    for packed in [[],['-z','pack-relative-relocs']]:
                        flags=['-pie','-z','notext',*packed]
                        result,path=self.link(flavor,[obj],flags,warm=True)
                        self.assertEqual(result.returncode,0,result.stderr)
                        reference,other=self.link(flavor,[obj],flags,reference=True,output='ifunc-reference')
                        self.assertEqual(reference.returncode,0,reference.stderr)
                        for output in [path,other]:
                            image=elf(output);h,pcrel=image['sections']['.rodata'];_,word=image['sections']['.data']
                            canonical=h[3]+struct.unpack_from('<i',pcrel)[0]
                            pointer=struct.unpack_from('<Q' if bits==64 else '<I',word)[0]
                            # A RELA image may leave the word zero and carry
                            # the effective pointer in its RELATIVE addend.
                            if '.rela.dyn' in image['sections']:
                                for at,info,addend in struct.iter_unpack('<QQq',image['sections']['.rela.dyn'][1]):
                                    if at==image['sections']['.data'][0][3] and info==8:pointer=addend&0xffffffffffffffff
                            if flavor=='ld.lld':
                                self.assertEqual(pointer,canonical,(bits,global_symbol,packed))
                                _,records=image['sections']['.symtab'];_,names=image['sections']['.strtab']
                                chosen=[struct.unpack_from('<IBBHQQ',records,i) for i in range(0,len(records),24)
                                        if names[struct.unpack_from('<I',records,i)[0]:].split(b'\0',1)[0]==b'choose']
                                self.assertEqual(len(chosen),1)
                                self.assertEqual((chosen[0][1]&15,chosen[0][4]),(2,canonical))
                                section=list(image['sections'].values())[chosen[0][3]][0]
                                self.assertTrue(section[3]<=canonical<section[3]+section[5])
                            else:
                                _,records=image['sections']['.rela.dyn']
                                self.assertTrue(any(struct.unpack_from('<QQq',records,i)[0]==image['sections']['.data'][0][3]
                                                    and struct.unpack_from('<QQq',records,i)[1]==37
                                                    for i in range(0,len(records),24)))
                        fresh,cold=self.link(flavor,[obj],[*flags,'--incremental'],output='ifunc-fresh')
                        self.assertEqual(fresh.returncode,0,fresh.stderr)
                        self.assertEqual(path.read_bytes(),cold.read_bytes())
        # The host interpreter runs the IRELATIVE stub; compare the actual
        # runtime pointer against a direct PC32 address, then call it.
        obj=self.obj('ifunc-runtime', '.text\n.globl _start\n_start: lea choose(%rip),%rax\n'
                     'cmp pointer(%rip),%rax\nsetne %dil\nmovzbl %dil,%edi\nmov $60,%eax\nsyscall\n'
                     '.type choose,@gnu_indirect_function\nchoose: lea impl(%rip),%rax\nret\nimpl:ret\n'
                     '.data\npointer:.quad choose\n')
        for reference in [False,True]:
            result,path=self.link('ld.lld',[obj],['-pie','--dynamic-linker=/lib64/ld-linux-x86-64.so.2'],reference=reference,output='runtime')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(self.tool([path]).returncode,0)

    def riscv_pair(self,image,store=False):
        header,code=image['sections']['.text']
        high,low=struct.unpack_from('<II',code)
        value=high&0xfffff000
        if value&0x80000000: value-=1<<32
        immediate=(((low>>25)<<5)|((low>>7)&31)) if store else low>>20
        if immediate&0x800: immediate-=4096
        return header[3]+value+immediate

    def riscv_reference(self,flavor,obj,bits,flags=()):
        if flavor=='ld.lld': return self.link(flavor,[obj],flags,reference=True,output='riscv-reference')
        output=self.root/'riscv-reference'
        result=self.tool(['riscv64-linux-gnu-ld','-m','elf'+str(bits)+'lriscv',*flags,obj,'-o',output])
        return result,output

    def test_f1051_riscv_low_addends_and_warning_policy(self):
        for bits in [32,64]:
            for store in [False,True]:
                for addend in [-8,0,8]:
                    expr='hi_label'+('+' if addend>=0 else '')+str(addend)
                    opcode='sw a1,0(a0)' if store else 'addi a0,a0,0'
                    kind='R_RISCV_PCREL_LO12_S' if store else 'R_RISCV_PCREL_LO12_I'
                    source=('.option norelax\n.option norvc\n.text\n.globl _start\n_start:\nhi_label: auipc a0,0\n'
                            '.reloc hi_label,R_RISCV_PCREL_HI20,sym\nlo_label: '+opcode+'\n.reloc lo_label,'+kind+','+expr+
                            '\nret\n.data\nsym:.quad 1,2,3\n')
                    obj=self.obj('riscv-low',source,'riscv'+str(bits)+'-linux-gnu')
                    for flavor in ['bald','ld.lld']:
                        flags=['--no-relax']
                        result,path=self.link(flavor,[obj],flags,warm=True)
                        reference,other=self.riscv_reference(flavor,obj,bits,flags)
                        if flavor=='ld.lld' and addend:
                            self.assertNotEqual(result.returncode,0,result.stderr)
                            self.assertNotEqual(reference.returncode,0,reference.stderr)
                            self.assertIn(b'warning:',result.stderr)
                            self.assertIn(b'warning:',reference.stderr)
                            continue
                        self.assertEqual(result.returncode,0,result.stderr)
                        image=elf(path)
                        self.assertEqual(self.riscv_pair(image,store),image['sections']['.data'][0][3]+addend)
                        self.assertEqual(reference.returncode,0,reference.stderr)
                        ref=elf(other)
                        self.assertEqual(self.riscv_pair(ref,store),ref['sections']['.data'][0][3]+addend)
        # LLD's S+A can name a different high part. Its warning ignores A
        # in the target address, but computes its PC base from S; the
        # resulting low displacement therefore includes A once.
        obj=self.obj('low-anchor', '.option norelax\n.option norvc\n.text\n.globl _start\n'
                     '_start: anchor: nop\nnop\nhi_label: auipc a0,%pcrel_hi(sym)\n'
                     'lo_label: addi a0,a0,0\n.reloc lo_label,R_RISCV_PCREL_LO12_I,anchor+8\nret\n.data\nsym:.quad 1\n', 'riscv64-linux-gnu')
        for flags in [[],['--fatal-warnings'],['--fatal-warnings','-w']]:
            result,path=self.link('ld.lld',[obj],flags,warm=True)
            reference,other=self.riscv_reference('ld.lld',obj,64,flags)
            self.assertEqual(result.returncode==0,reference.returncode==0,(result.stderr,reference.stderr))
            self.assertEqual(result.returncode==0,'--fatal-warnings' not in flags or '-w' in flags)
            self.assertEqual(b'non-zero addend' in result.stderr,'-w' not in flags,result.stderr)
            if result.returncode==0:
                image=elf(path);ref=elf(other)
                # Two leading nops shift the pair by eight bytes.
                for data in [image,ref]:
                    h,code=data['sections']['.text']
                    copy=dict(data);copy['sections']=dict(data['sections'])
                    row=list(h);row[3]+=8
                    copy['sections']['.text']=(row,code[8:])
                    self.assertEqual(self.riscv_pair(copy),data['sections']['.data'][0][3]+8)
                retained,_=self.link('ld.lld',[obj],flags,warm=True)
                self.assertEqual(retained.returncode,0,retained.stderr)
                self.assertEqual(b'warning:' in retained.stderr,'-w' not in flags,retained.stderr)

    def test_f1052_riscv_got_high_addends_include_paired_low(self):
        for bits in [32,64]:
            for kind,width,tls in [('R_RISCV_GOT_HI20',1,False),('R_RISCV_TLS_GOT_HI20',1,True),('R_RISCV_TLS_GD_HI20',2,True)]:
                for addend in [-8,0,8]:
                    expr='sym'+('+' if addend>=0 else '')+str(addend)
                    source=('.option norelax\n.option norvc\n.text\n.globl _start\n_start:\nhi_label: auipc a0,0\n'
                            '.reloc hi_label,'+kind+','+expr+'\nlo_label: '+('lw' if bits==32 else 'ld')+
                            ' a0,0(a0)\n.reloc lo_label,R_RISCV_PCREL_LO12_I,hi_label\nret\n'+
                            ('.section .tdata,"awT",@progbits' if tls else '.data')+'\nsym:.quad 1,2,3\n')
                    obj=self.obj('riscv-high',source,'riscv'+str(bits)+'-linux-gnu')
                    for flavor in ['bald','ld.lld']:
                        flags=['--no-relax']
                        result,path=self.link(flavor,[obj],flags,warm=True)
                        reference,other=self.riscv_reference(flavor,obj,bits,flags)
                        if flavor=='bald' and addend and kind=='R_RISCV_GOT_HI20':
                            self.assertNotEqual(result.returncode,0,(bits,kind,addend,result.stderr))
                            self.assertIn(b'dangerous relocation',result.stderr)
                            self.assertNotEqual(reference.returncode,0,reference.stderr)
                            self.assertIn(b'dangerous relocation',reference.stderr)
                            continue
                        self.assertEqual(result.returncode,0,result.stderr)
                        self.assertEqual(reference.returncode,0,reference.stderr)
                        for output in [path,other]:
                            image=elf(output);got,data=image['sections']['.got']
                            slot=got[3]+len(data)-width*(bits//8)
                            self.assertEqual(self.riscv_pair(image),slot+(addend if flavor=='ld.lld' else 0),(bits,kind,addend,flavor))
                        fresh,cold=self.link(flavor,[obj],[*flags,'--incremental'],output='riscv-fresh')
                        self.assertEqual(fresh.returncode,0,fresh.stderr)
                        self.assertEqual(path.read_bytes(),cold.read_bytes())

    def test_f1053_aarch64_got_load_addends_follow_the_selected_dialect(self):
        for big in [False,True]:
            for addend in [0,8,-8,4096]:
                expression='sym'+str(addend) if addend<0 else 'sym+'+str(addend)
                source=('.text\n.globl _start\n_start: adrp x0,:got:'+expression+
                        '\nldr x0,[x0,:got_lo12:'+expression+']\nldr x1,:got:'+expression+
                        '\nret\n.data\n.p2align 3\nsym:.quad 0,1\n')
                obj=self.obj('got-addend',source,'aarch64_be-linux-gnu' if big else 'aarch64-linux-gnu')
                for flavor in ['bald','ld.lld']:
                    for relax in [[],['--no-relax']]:
                        flags=['-static',*relax]
                        result,path=self.link(flavor,[obj],flags)
                        self.assertEqual(result.returncode,0,result.stderr)
                        image=elf(path)
                        text,code=image['sections']['.text']
                        got,data=image['sections']['.got']
                        slots=[got[3]+offset for offset in range(0,len(data),8)
                               if struct.unpack_from(image['endian']+'Q',data,offset)[0]==image['sections']['.data'][0][3]]
                        self.assertEqual(len(slots),1)
                        addresses,relaxed=got_addresses(image)
                        expected=slots[0]+(addend if flavor=='ld.lld' else 0)
                        self.assertEqual(addresses,[image['sections']['.data'][0][3] if relaxed else expected,expected])
                        if flavor=='ld.lld':
                            reference,other=self.link(flavor,[obj],flags,reference=True,output='reference')
                        else:
                            other=self.root/'gnu-reference'
                            reference=self.tool(['aarch64-linux-gnu-ld',*(['-EB'] if big else []),*flags,obj,'-o',other])
                        self.assertEqual(reference.returncode,0,reference.stderr)
                        # Different default VMAs/GOT headers are expected; the same
                        # dialect-relative slot selection is independently decoded.
                        ref=elf(other);th,code=ref['sections']['.text'];gh,words=ref['sections']['.got']
                        slot=next(gh[3]+offset for offset in range(0,len(words),8)
                                  if struct.unpack_from(ref['endian']+'Q',words,offset)[0]==ref['sections']['.data'][0][3])
                        addresses,relaxed=got_addresses(ref)
                        expected=slot+(addend if flavor=='ld.lld' else 0)
                        self.assertEqual(addresses,[ref['sections']['.data'][0][3] if relaxed else expected,expected])

    def test_f522_short_numeric_formats_and_incoming_pc16_keep_their_actual_ranges(self):
        from correctness_unwind import frames,check_header
        def pointer(name,encoding,width,relative=False):
            body=bytes(4)+b'\1zR\0\1\x78\x10\1'+bytes([encoding])+b'\x0c\7\10\x90\1'
            body+=bytes((-len(body)-4)%4);cie=struct.pack('<I',len(body))+body
            body=struct.pack('<I',len(cie)+4)+bytes(width)+(8).to_bytes(width,'little')+b'\0'
            body+=bytes((-len(body)-4)%4);fde=struct.pack('<I',len(body))+body
            rtype=(13 if relative else 12) if width==2 else (2 if relative else 10)
            relas=struct.pack('<QQq',len(cie)+8,(1<<32)|rtype,0)
            return elf_object(self.root/(name+'.o'),[
                {'name':'.text','type':1,'flags':6,'data':b'\xc3'*8},
                {'name':'.eh_frame','type':1,'flags':2,'align':4,'data':cie+fde+bytes(4)},
                {'name':'.rela.eh_frame','type':4,'align':8,'entsize':24,'link':'.symtab','info':'.eh_frame','data':relas}],
                [{'name':'_start','section':'.text','type':2,'visibility':2}])
        def options(text,eh,pie):
            return [*(['-pie'] if pie else []),'--eh-frame-hdr','--no-ld-generated-unwind-info',
                    f'-Ttext={text:#x}',f'--section-start=.eh_frame={eh:#x}','--section-start=.eh_frame_hdr=0x6000']
        # Raw R_PC16 follows the selected GNU/LLD relocation range, independently
        # of the encoded unsigned format. The incoming contract is preserved.
        for text,accepted_lld in [(0x9000,True),(0x9040,False)]:
            obj=pointer('raw-pc16',0x12,2,True)
            for flavor in ['bald','ld.lld']:
                for reference in [True,False]:
                    flags=options(text,0x1000,False)
                    if flavor=='ld.lld':
                        flags.remove('--no-ld-generated-unwind-info');flags+=['--image-base=0']
                    result,path=self.link(flavor,[obj],flags,reference=reference)
                    accepted=flavor=='bald' or accepted_lld
                    self.assertEqual(result.returncode==0,accepted,(flavor,reference,result.stderr))
                    if accepted:
                        image,cies,fdes=frames(path);self.assertEqual(fdes[0]['pc'],text);check_header(image,fdes)
        # Absolute explicit unsigned and signed encodings retain their numeric
        # format after adding PC-relative application. GNU rejects these narrow
        # absolute PIE relocations before CIE conversion, so assert that oracle
        # difference and independently verify every successful converted field.
        for width,positive in [(2,0x9040),(4,0x80004040)]:
            for signed in [False,True]:
                encoding=(2 if width==2 else 3)|(8 if signed else 0)
                for negative in [False,True]:
                    text,eh=(0x1000,0x4000) if negative else (positive,0x1000)
                    obj=pointer(f'converted-{width}-{signed}-{negative}',encoding,width)
                    expected=signed==negative
                    flags=options(text,eh,True)
                    reference,_=self.link('bald',[obj],flags,reference=True)
                    self.assertNotEqual(reference.returncode,0,reference.stderr)
                    self.assertIn(b'relocation',reference.stderr)
                    result,path=self.link('bald',[obj],flags,warm=True)
                    self.assertEqual(result.returncode==0,expected,(width,signed,negative,result.stderr))
                    if not expected:continue
                    image,cies,fdes=frames(path)
                    self.assertEqual(cies[fdes[0]['cie']]['function_encoding'],encoding|0x10)
                    self.assertEqual(fdes[0]['pc'],text);self.assertEqual(fdes[0]['extent'],8)
                    check_header(image,fdes)
                    retained,_=self.link('bald',[obj],flags,warm=True)
                    fresh,cold=self.link('bald',[obj],[*flags,'--incremental'],output='converted-fresh')
                    self.assertEqual(retained.returncode,0,retained.stderr)
                    self.assertEqual(fresh.returncode,0,fresh.stderr)
                    self.assertEqual(path.read_bytes(),cold.read_bytes())

    def test_f522_overlong_augmentation_size_leb_remains_valid_after_r_insertion(self):
        for width in [2,3,10]:
            body=bytes(4)+b'\1zS\0\1\x78\x10'+b'\x81'+b'\x80'*(width-2)+b'\0\0'+b'\x0c\7\10\x90\1'
            body+=bytes((-len(body)-4)%4);cie=struct.pack('<I',len(body))+body
            fde=struct.pack('<IIQQ',24,len(cie)+4,0,8)+bytes(4)
            obj=elf_object(self.root/'overlong-augmentation.o',[
                {'name':'.text','type':1,'flags':6,'data':b'\xc3'*16},
                {'name':'.eh_frame','type':1,'flags':2,'align':8,'data':cie+fde+bytes(4)},
                {'name':'.rela.eh_frame','type':4,'align':8,'entsize':24,'link':'.symtab','info':'.eh_frame',
                 'data':struct.pack('<QQq',len(cie)+8,(1<<32)|1,0)}],
                [{'name':'_start','section':'.text','type':2,'visibility':2}])
            flags=['-pie','--eh-frame-hdr']
            oracle,_=self.link('bald',[obj],flags,reference=True,output='overlong-reference')
            self.assertEqual(oracle.returncode,0,oracle.stderr)
            # GNU accepts nonminimal ULEBs; its conversion itself assumes a
            # one-byte size. Independently prove the candidate's complete CIE
            # bounds and FDE target instead of copying that assumption.
            result,path=self.link('bald',[obj],flags,warm=True)
            self.assertEqual(result.returncode,0,(width,result.stderr))
            image=elf(path);header,data=image['sections']['.eh_frame']
            self.assertEqual(data[9:13],b'zRS\0')
            self.assertEqual(data[16:16+width],b'\x82'+b'\x80'*(width-2)+b'\0')
            entry=struct.unpack_from('<I',data)[0]+4
            relative,extent=struct.unpack_from('<qQ',data,entry+8)
            self.assertEqual((header[3]+entry+8+relative,extent),(image['sections']['.text'][0][3],8))
            report=self.tool(['readelf','-wf',path])
            self.assertEqual(report.returncode,0,report.stderr)
            self.assertIn(b'DW_CFA_def_cfa: r7 (rsp) ofs 8',report.stdout)
            self.assertEqual(report.stderr,b'')
            fresh,cold=self.link('bald',[obj],[*flags,'--incremental'],output='overlong-fresh')
            self.assertEqual(fresh.returncode,0,fresh.stderr);self.assertEqual(path.read_bytes(),cold.read_bytes())

    def test_f629_terminator_only_input_does_not_define_a_missing_header(self):
        valid=self.obj('nonempty-frames','.text\nreal_frame:\n.cfi_startproc\nret\n.cfi_endproc\n')
        for padding in [0,4,8]:
            empty=self.obj('empty-frames','.section .eh_frame,"a",@progbits\n.long 0\n.zero '+str(padding)+'\n')
            for weak in [False,True]:
                source='.text\n.globl _start\n_start:ret\n'+('.weak __GNU_EH_FRAME_HDR\n' if weak else '')+'.data\n.quad __GNU_EH_FRAME_HDR\n'
                main=self.obj('empty-header-reference',source)
                for nonempty in [False,True]:
                    objects=[main,empty,*([valid] if nonempty else [])]
                    for reference in [False,True]:
                        result,path=self.link('bald',objects,['--eh-frame-hdr'],reference=reference,warm=not reference)
                        defined=nonempty or padding>=8
                        self.assertEqual(result.returncode==0,defined or weak,(padding,weak,nonempty,reference,result.stderr))
                        self.assertNotEqual(result.returncode,101,result.stderr)
                        if result.returncode:continue
                        image=elf(path);value=struct.unpack_from('<Q',image['sections']['.data'][1])[0]
                        if defined:
                            self.assertEqual(value,image['sections']['.eh_frame_hdr'][0][3])
                            if not nonempty:self.assertEqual(struct.unpack_from('<I',image['sections']['.eh_frame_hdr'][1],8)[0],0)
                        else:
                            self.assertNotIn('.eh_frame_hdr',image['sections']);self.assertEqual(value,0)
                        if not reference:
                            fresh,cold=self.link('bald',objects,['--eh-frame-hdr','--incremental'],output='empty-header-fresh')
                            self.assertEqual(fresh.returncode,0,fresh.stderr);self.assertEqual(path.read_bytes(),cold.read_bytes())

    def test_f1058_malformed_fde_patch_declines_without_mutating_the_output(self):
        main=self.obj('main','extern int g(int); void _start(void){g(1);}',
                      flags=['-x','c','-O1','-fno-pie'])
        obj=self.obj('changed','int g(int x){return x*2;} int h(int x){return x+1;}',
                     flags=['-x','c','-O1','-fno-pie'])
        original=obj.read_bytes()
        section=elf(obj)['sections']['.eh_frame'][0]
        begin,stop=section[4],section[4]+section[5]
        records=[]
        at=begin
        while at+8<=stop:
            length,identity=struct.unpack_from('<II',original,at)
            if not length: break
            if identity: records.append(at)
            at+=length+4
        self.assertGreaterEqual(len(records),2)
        for flavor in ['bald','ld.lld']:
            for length in [1,3,4,7,8,11]:
                obj.write_bytes(original)
                first,path=self.link(flavor,[main,obj],warm=True)
                self.assertEqual(first.returncode,0,first.stderr)
                frozen=path.read_bytes()
                corrupt=bytearray(original)
                struct.pack_into('<I',corrupt,records[-1],length)
                obj.write_bytes(corrupt)
                retained,_=self.link(flavor,[main,obj],warm=True)
                self.assertNotEqual(retained.returncode,101,retained.stderr)
                self.assertNotIn(b'panicked at',retained.stderr)
                fresh,cold=self.link(flavor,[main,obj],['--incremental'],output='fresh-malformed')
                self.assertEqual(retained.returncode,fresh.returncode,(flavor,length,retained.stderr,fresh.stderr))
                if fresh.returncode:
                    if path.exists(): self.assertEqual(path.read_bytes(),frozen)
                    self.assertIn(b'eh_frame',fresh.stderr)
                else:
                    # A short range that the full GNU reader tolerates must
                    # still decline the stricter re-place proof, then agree
                    # with the full writer instead of copying past a record.
                    self.assertIn(b're-place declined:',retained.stderr)
                    self.assertEqual(path.read_bytes(),cold.read_bytes())
                reference,_=self.link(flavor,[main,obj],['--eh-frame-hdr'],reference=True)
                if flavor=='ld.lld': self.assertEqual(reference.returncode==0,length==11,(length,reference.stderr))
                else: self.assertIn(b'eh_frame',reference.stderr)
                obj.write_bytes(original)
                recovered,_=self.link(flavor,[main,obj],warm=True)
                self.assertEqual(recovered.returncode,0,recovered.stderr)
                clean,cold=self.link(flavor,[main,obj],['--incremental'],output='recovered-fresh')
                self.assertEqual(clean.returncode,0,clean.stderr)
                self.assertEqual(path.read_bytes(),cold.read_bytes())


if __name__=='__main__':
    unittest.main()
