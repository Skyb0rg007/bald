#!/usr/bin/env python3
"""PE virtual BSS tails stay compact across cold and native incremental links."""
import json
import os
from pathlib import Path
import resource
import re
import uuid
import struct
import subprocess
import sys
import unittest
from correctness_completion_support import Audit
from reference_lld import reference_lld

Audit.binary=Path(sys.argv.pop(1)).resolve()


def bounded_file_size():
    resource.setrlimit(resource.RLIMIT_FSIZE,(64<<20,64<<20))


class Pe:
    def __init__(self,path):
        self.data=path.read_bytes()
        pe=struct.unpack_from('<I',self.data,60)[0];optional=pe+24
        self.base=struct.unpack_from('<Q',self.data,optional+24)[0]
        self.image_size=struct.unpack_from('<I',self.data,optional+56)[0]
        self.aggregates=struct.unpack_from('<III',self.data,optional+4)
        self.file_alignment=struct.unpack_from('<I',self.data,optional+36)[0]
        self.characteristics={}
        self.sections={}
        at=optional+struct.unpack_from('<H',self.data,pe+20)[0]
        for index in range(struct.unpack_from('<H',self.data,pe+6)[0]):
            row=at+40*index;name=self.data[row:row+8].rstrip(b'\0').decode()
            self.sections[name]=struct.unpack_from('<IIII',self.data,row+8)
            self.characteristics[name]=struct.unpack_from('<I',self.data,row+36)[0]
    def raw(self,name):
        size,rva,raw,at=self.sections[name]
        return self.data[at:at+raw]
    def read(self,rva,size):
        for virtual,start,raw,at in self.sections.values():
            if start<=rva and rva+size<=start+virtual:
                offset=rva-start
                return self.data[at+offset:at+min(offset+size,raw)]+bytes(max(0,offset+size-max(raw,offset)))
        raise AssertionError(hex(rva))


class VirtualTail(Audit):
    def tool(self,args,cache=False):
        return subprocess.run(list(map(str,args)),cwd=self.root,
            env=dict(os.environ,BALD_CACHE=str(self.root/'cache') if cache else 'off',RAYON_NUM_THREADS='1'),
            preexec_fn=bounded_file_size,capture_output=True,timeout=90)

    def link_pe(self,obj,mode='msvc',flags=(),reference=False,cache=False,output='image.exe'):
        destination=self.root/output
        if mode=='msvc':
            binary=reference_lld('lld-link') if reference else self.root/'lld-link'
            args=['/entry:entry','/subsystem:console','/nodefaultlib','/opt:noref','/out:'+str(destination)]
        else:
            binary=('x86_64-w64-mingw32-ld' if mode=='gnu' else reference_lld('ld.lld')) if reference else self.root/('bald' if mode=='gnu' else 'ld.lld')
            args=['-m','i386pep','-e','entry','--subsystem','console','-o',destination]
        if not reference:args=['--no-fork','--threads=1','--stats',*args]
        result=self.tool([binary,*args,*flags,obj],cache=cache)
        self.assertEqual(result.returncode,0,(mode,reference,result.stderr.decode()))
        return destination,result.stderr.decode()

    def source(self,size,value=7,common=32):
        return f'''.text
.globl entry
entry: movq initialized(%rip),%rax
movq first(%rip),%rcx
addq (%rcx),%rax
movq last(%rip),%rcx
addq (%rcx),%rax
movq cptr(%rip),%rcx
addq (%rcx),%rax
ret
.data
.globl initialized
initialized: .quad {value}
first: .quad big
last: .quad big+{size-8}
cptr: .quad common
.bss
.p2align 6
.globl big
big: .zero {size}
.comm common,{common},4
'''

    def inspect(self,path,size,value=7):
        image=Pe(path);raw=image.raw('.data')
        self.assertEqual(struct.unpack_from('<Q',raw)[0],value)
        pointers=struct.unpack_from('<3Q',raw,8)
        start,end,common=(pointer-image.base for pointer in pointers)
        self.assertEqual(end-start,size-8)
        self.assertEqual(start%64,0)
        for address in [start,end,common]:self.assertEqual(image.read(address,8),bytes(8),(str(path),hex(address),image.sections))
        self.assertLess(len(image.data),64<<20)
        return image

    def test_large_bss_and_common_stay_virtual_in_all_personalities(self):
        for size in [0x1000000,0x80000000]:
            obj=self.obj('large',self.source(size),'x86_64-windows-msvc')
            for mode in ['msvc','mingw','gnu']:
                for reference in [True,False]:
                    path,_=self.link_pe(obj,mode,reference=reference)
                    image=self.inspect(path,size)
                    virtual,_,raw,_=image.sections['.bss' if mode=='gnu' else '.data']
                    self.assertGreaterEqual(virtual,size)
                    self.assertLess(raw,4096)

    def test_initialized_interior_gaps_and_chained_merges(self):
        source=self.source(4096)+'''.section .gap,"bw"
.zero 384
.section .late,"dw"
.quad 0x1122334455667788
'''
        obj=self.obj('gaps',source,'x86_64-windows-msvc')
        flags=['/merge:.gap=.data','/merge:.late=.middle','/merge:.middle=.data']
        prefixes=[]
        for reference in [True,False]:
            path,_=self.link_pe(obj,flags=flags,reference=reference)
            image=Pe(path);raw=image.raw('.data')
            self.assertIn(struct.pack('<Q',0x1122334455667788),raw)
            self.assertLess(image.sections['.data'][2],image.sections['.data'][0])
            prefixes.append(raw[32:].rstrip(b'\0'))
        self.assertEqual(prefixes[0],prefixes[1])

    def test_code_merged_zero_storage_has_no_trap_padding(self):
        obj=self.obj('code-bss',self.source(4096),'x86_64-windows-msvc')
        for reference in [True,False]:
            path,_=self.link_pe(obj,flags=['/merge:.bss=.text'],reference=reference,output='oracle.exe' if reference else 'candidate.exe')
            image=self.inspect(path,4096)
            self.assertLess(image.sections['.text'][2],image.sections['.text'][0])
            result=self.checked(['uv','run','--script',Path(__file__).with_name('pe-emulate.py').resolve(),path,'--json'])
            record=json.loads(result)
            self.assertIsNone(record['fault'],record)
            self.assertEqual(record['exit_code'],7)

    def test_native_code_bss_move_zeroes_new_prefix_storage(self):
        for step,size in enumerate([4096,8192]):
            source=self.source(size,value=31+step).replace('big+'+str(size-8),'big+4088')
            obj=self.obj('moving-code-bss',source,'x86_64-windows-msvc')
            path,log=self.link_pe(obj,flags=['/incremental','/merge:.bss=.text'],cache=True,output='moving-code.exe')
            self.inspect(path,4096,31+step)
            if step:self.assertIn('patch-link:',log)
            result=self.checked(['uv','run','--script',Path(__file__).with_name('pe-emulate.py').resolve(),path,'--json'])
            record=json.loads(result)
            self.assertIsNone(record['fault'],record)
            self.assertEqual(record['exit_code'],31+step)

    def test_ordered_callback_patch_totals_use_compact_raw_extent(self):
        for step,count in enumerate([1,2]):
            source=self.source(0x80000000)+'.text\ncallback: ret\n.section .CRT$XCU,"dr"\n'+'.quad callback\n'*count
            obj=self.obj('callbacks',source,'x86_64-windows-msvc')
            path,log=self.link_pe(obj,flags=['/incremental'],cache=True,output='callbacks.exe')
            image=self.inspect(path,0x80000000)
            if step:self.assertIn('patch-link:',log)
            self.assert_aggregates(image)

    def test_first_import_patch_into_merged_data_does_not_back_virtual_tail(self):
        names=b'api\0sample.dll\0'
        imported=self.root/'import.obj'
        imported.write_bytes(struct.pack('<HHHHIIHH',0,65535,0,0x8664,0,len(names),0,4)+names)
        library=self.root/'import.lib'
        self.checked(['llvm-ar','rcs',library,imported])
        for step in range(3):
            source='.text\n.globl entry\nentry: ret\n.data\n.quad '+('0' if not step else '__imp_api')+'\n.quad '+str(step)+'\n.bss\n.zero 0x80000000\n'
            obj=self.obj('import-edit',source,'x86_64-windows-msvc')
            path,log=self.link_pe(obj,flags=['/incremental','/merge:.idata=.data',library],cache=True,output='imports.exe')
            image=Pe(path)
            self.assertLess(len(image.data),64<<20)
            self.assertLess(image.sections['.data'][2],64<<20)
            self.assert_aggregates(image)
            if step:
                self.assertIn('patch-link:',log)
                pointer=struct.unpack_from('<Q',image.raw('.data'))[0]-image.base
                self.assertEqual(len(image.read(pointer,8)),8)

    def test_first_initialized_patch_uses_prefix_capacity_before_large_bss(self):
        # With no original initialized .data, default BSS merging still needs
        # free capacity before that BSS for a future initialized contribution.
        entry=self.obj('fixed','.globl entry\nentry: xorl %eax,%eax\nret\n.section .rdata,"dr"\n.quad big\n','x86_64-windows-msvc')
        for step in range(3):
            source='.bss\n.globl big\nbig: .zero 0x80000000\n'
            if step:source+='\n.data\n.quad '+str(21+step)+'\n'
            obj=self.obj('new-data',source,'x86_64-windows-msvc')
            path,log=self.link_pe(obj,flags=['/incremental',entry],cache=True,output='first-data.exe')
            image=Pe(path)
            self.assertLess(len(image.data),64<<20)
            if not step:self.assertEqual(image.sections['.data'][2],0)
            else:
                self.assertIn('patch-link:',log)
                self.assertEqual(struct.unpack_from('<Q',image.raw('.data'))[0],21+step)
                self.assertLess(image.sections['.data'][2],64<<20)

    def assert_aggregates(self,image):
        sizes=[0,0,0]
        for name,(virtual,_,raw,_) in image.sections.items():
            chars=image.characteristics[name]
            index=0 if chars&0x20 else 2 if chars&0x80 else 1
            sizes[index]+=((virtual+image.file_alignment-1)//image.file_alignment)*image.file_alignment if chars&0x80 else raw
        self.assertEqual(tuple(sizes),image.aggregates)

    def test_native_bss_move_with_pdb_retains_matching_physical_geometry_and_guid(self):
        pdb=self.root/'virtual.pdb';guids=[]
        for step,size in enumerate([4096,4096,8192,12288]):
            if step!=1:
                source=self.source(size,value=19+step).replace('big+'+str(size-8),'big+4088')
                obj=self.obj('pdb-edit',source,'x86_64-windows-msvc')
            path,log=self.link_pe(obj,flags=['/incremental','/debug:full','/pdb:'+str(pdb)],cache=True,output='pdb.exe')
            image=self.inspect(path,4096,19 if step==1 else 19+step)
            self.assert_aggregates(image)
            if step==1:self.assertIn('null-link:',log)
            if step>=2:self.assertIn('patch-link:',log)
            record=image.data.index(b'RSDS')
            guid=image.data[record+4:record+20]
            dump=self.checked(['llvm-pdbutil','dump','--summary','--section-headers',pdb]).decode()
            match=re.search(r'GUID:\s*({[0-9A-Fa-f-]+})',dump)
            self.assertIsNotNone(match,dump)
            self.assertEqual(uuid.UUID(match[1]).bytes_le,guid)
            guids.append(guid)
            # The PDB's section-header stream must contain the exact physical
            # section headers, including compact raw extents and virtual BSS.
            pe=struct.unpack_from('<I',image.data,60)[0]
            first=pe+24+struct.unpack_from('<H',image.data,pe+20)[0]
            headers=image.data[first:first+40*len(image.sections)]
            self.assertIn(headers,pdb.read_bytes())
        self.assertEqual(guids[0],guids[1])
        self.assertNotEqual(guids[1],guids[2])

    def test_incremental_null_edit_and_bss_growth_keep_compact_physical_storage(self):
        for size in [4096,0x80000000]:
            for step,(value,common) in enumerate([(7,32),(7,32),(11,32),(13,256)]):
                if step!=1:obj=self.obj('edit',self.source(size,value,common),'x86_64-windows-msvc')
                path,log=self.link_pe(obj,flags=['/incremental'],cache=True,output=f'incremental-{size}.exe')
                image=self.inspect(path,size,value)
                self.assert_aggregates(image)
                self.assertLess(image.sections['.data'][2],image.sections['.data'][0])
                if step==1:self.assertIn('null-link:',log)
                if step==2:self.assertIn('patch-link:',log)
                if step==3:self.assertTrue('patch-link:' in log or 'incremental patch declined:' in log,log)
                if size==4096:
                    result=self.checked(['uv','run','--script',Path(__file__).with_name('pe-emulate.py').resolve(),path,'--json'])
                    record=json.loads(result)
                    self.assertIsNone(record['fault'],record)
                    self.assertEqual(record['exit_code'],value)

if __name__=='__main__':unittest.main()
