#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""F113--F115: capacity, live-slot sentinels, TLS aggregate headers and execution."""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from script_support import load_script
pe=load_script('pe-emulate.py')
BINARY=str(Path(sys.argv.pop(1)).resolve())
ROWS=[]

class Contracts(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='bald-f113-')
        self.addCleanup(self.tmp.cleanup)
        self.d=Path(self.tmp.name);(self.d/'fresh').mkdir()

    def tool(self,*args,fresh=False):
        p=subprocess.run(list(map(str,args)),cwd=self.d,capture_output=True,text=True,timeout=60,
            env=dict(os.environ,BALD_CACHE='0' if fresh else str(self.d/'cache'),RAYON_NUM_THREADS='1'))
        self.assertEqual(p.returncode,0,p.stderr)
        return p.stderr

    def asm(self,name,source,arch='x86_64'):
        (self.d/(name+'.s')).write_text(source)
        self.tool('clang','-target',arch+'-pc-windows-msvc','-c',name+'.s','-o',name+'.obj')

    def link(self,inputs,flags=(),fresh=False):
        name='fresh/out.exe' if fresh else 'out.exe'
        log=self.tool(BINARY,'--no-fork','--threads=1','--stats','/incremental','/nodefaultlib',
            '/entry:entry','/subsystem:console','/safeseh:no','/opt:noref',*flags,*inputs,'/out:'+name,fresh=fresh)
        ROWS.append(dict(test=self.id(),fresh=fresh,log=log))
        return pe.parse((self.d/name).read_bytes()),log

    def execute(self,expected):
        for name in ('out.exe','fresh/out.exe'):
            for slide in (False,True):
                result=pe.run(self.d/name,relocate=slide)
                self.assertIsNone(result.fault,result)
                self.assertEqual(result.exit_code,expected,result)

    def test_F113_capacity_fallback_and_scale_integrity(self):
        self.asm('entry','.text\n.globl entry\nentry:mov value(%rip),%eax;ret\n.data\n.quad entry\n')
        for step,size in enumerate((16,65536,131072,262144,16,524288,16)):
            self.asm('data',f'.data\n.globl value\nvalue:.long 7\n.space {size},0x55\n')
            if step==2:(self.d/'cache.pe-reserve').write_text('.data 4294967295\n.text 0\n.rdata 2147483648\n')
            _,log=self.link(['entry.obj','data.obj'])
            self.link(['entry.obj','data.obj'],fresh=True);self.execute(7)
            path=self.d/'cache.pe-reserve'
            if path.exists() and 'the reserve of ' in log:
                for row in path.read_text().splitlines():self.assertIn(int(row.rsplit(' ',1)[1]),range(1,17))
            self.assertIn('null-link:',self.link(['entry.obj','data.obj'])[1])

    def test_F113_guard_table_capacity_falls_back_and_recovers(self):
        self.asm('entry','.text\n.def entry;.scl 2;.type 32;.endef\n.globl entry\nentry:mov $7,%eax;ret\n.data\n.quad entry\n')
        self.asm('config','.section .rdata$config,"dr"\n.p2align 3\n.globl _load_config_used\n_load_config_used:.long 320\n.zero 124\n.quad __guard_fids_table,__guard_fids_count\n.long __guard_flags\n.zero 172\n')
        for count in (8,16,100000,8):
            text='.text\n.globl @feat.00\n.set @feat.00,0x4801\n'
            text+=''.join(f'.def fn{i};.scl 2;.type 32;.endef\n.globl fn{i}\nfn{i}:ret\n' for i in range(count))
            text+='.section .gfids$y,"dr"\n'+''.join(f'.symidx fn{i}\n' for i in range(count))
            self.asm('functions',text)
            inputs=['entry.obj','config.obj','functions.obj'];flags=['/guard:cf']
            for fresh in (False,True):
                image,log=self.link(inputs,flags,fresh=fresh)
                if count==100000 and not fresh:
                    self.assertIn('the reserve of .rdata is full',log)
                rva,_=image.directory(10)
                section=next(s for s in image.sections if s.rva<=rva<s.rva+len(s.raw))
                pointer,actual=struct.unpack_from('<QQ',section.raw,rva-section.rva+128)
                self.assertEqual(actual,count+1)
            self.assertIn('null-link:',self.link(inputs,flags)[1])

    def test_F114_slots_in_distinct_outputs_and_permission_changes(self):
        self.asm('entry','.text\n.globl entry\nentry:mov left(%rip),%eax;add right(%rip),%eax;add sentinel(%rip),%eax;ret\n.data\n.quad entry\n')
        self.asm('sentinel','.section .left,"dw"\n.globl sentinel\nsentinel:.long 31\n.section .right,"dw"\n.space 32,0x5a\n')
        for merge in (False,True):
            for step,(left,right) in enumerate(((4,128),(512,4),(4,512),(256,256),(4,4))):
                self.asm('edit',f'.section .left,"{"dr" if step%2 else "dw"}"\n.globl left\nleft:.long {7+step}\n.space {left},0x55\n.section .right,"dw"\n.globl right\nright:.long 11\n.space {right},0x66\n')
                flags=['/merge:.left=.right'] if merge else []
                self.link(['entry.obj','sentinel.obj','edit.obj'],flags)
                self.link(['entry.obj','sentinel.obj','edit.obj'],flags,fresh=True)
                self.execute(49+step)
                self.assertIn('null-link:',self.link(['entry.obj','sentinel.obj','edit.obj'],flags)[1])

    def test_F114_definition_handoffs_do_not_adopt_another_outputs_slot(self):
        self.asm('entry','.text\n.globl entry\nentry:mov value(%rip),%eax;add sentinel(%rip),%eax;ret\n.data\n.quad entry\n')
        self.asm('sentinel','.section .left,"dw"\n.globl sentinel\nsentinel:.long 31\n.section .right,"dw"\n.space 64,0x5a\n')
        for step,owner in enumerate(('a','b','a','b','a')):
            for name,section in (('a','.left'),('b','.right')):
                contents=f'.globl value\nvalue:.long {7+step}\n.space {4+32*step},0x66\n' if owner==name else '.space 16,0x55\n'
                self.asm(name,f'.section {section},"dw"\n'+contents)
            inputs=['entry.obj','sentinel.obj','a.obj','b.obj']
            self.link(inputs);self.link(inputs,fresh=True);self.execute(38+step)
            self.assertIn('null-link:',self.link(inputs)[1])

    def test_F115_TLS_aggregate_sizes_across_file_alignment(self):
        for arch in ('x86_64','i686','aarch64'):
            pre='_' if arch=='i686' else '';word='.long' if pre else '.quad';width=4 if pre else 8
            self.asm('entry',f'.text\n.globl {pre}entry\n{pre}entry:'+('mov w0,#7;ret' if arch=='aarch64' else 'mov $7,%eax;ret')+f'\n.data\n{word} {pre}entry\n',arch)
            for step,size in enumerate((16,500,508,512,16,504)):
                self.asm('tls',f'.data\n.globl {pre}tls_index\n{pre}tls_index:.long 0\n.section .tls,"dw"\n.p2align {4 if step%2==0 else 5}\ntls_start:.space {size},0x55\ntls_end:\n.section .rdata$tls,"dr"\n.p2align 3\n.globl {pre}_tls_used\n{pre}_tls_used:{word} tls_start,tls_end,{pre}tls_index,0\n.long {16*(step%3)},0\n',arch)
                warm,log=self.link(['entry.obj','tls.obj'])
                cold,_=self.link(['entry.obj','tls.obj'],fresh=True)
                for name,image in (('out.exe',warm),('fresh/out.exe',cold)):
                    data=(self.d/name).read_bytes();opt=struct.unpack_from('<I',data,0x3c)[0]+24
                    file_align=struct.unpack_from('<I',data,opt+36)[0]
                    totals=[0,0,0]
                    for section in image.sections:
                        index=0 if section.characteristics&0x20 else 2 if section.characteristics&0x80 else 1
                        totals[index]+=(section.vsize+file_align-1)//file_align*file_align
                    self.assertEqual(list(struct.unpack_from('<III',data,opt+4)),totals,(arch,size,name,log))
                    rva,_=image.directory(9)
                    section=next(s for s in image.sections if s.rva<=rva<s.rva+len(s.raw))
                    fields=struct.unpack_from('<'+('I' if pre else 'Q')*4,section.raw,rva-section.rva)
                    self.assertEqual(fields[1]-fields[0],size)
                    self.assertEqual(struct.unpack_from('<I',section.raw,rva-section.rva+4*width)[0],16*(step%3))
                self.execute(7)
                self.assertIn('null-link:',self.link(['entry.obj','tls.obj'])[1])

if __name__=='__main__':
    try:unittest.main()
    finally:
        if os.environ.get('BALD_AUDIT_ROWS'):Path(os.environ['BALD_AUDIT_ROWS']).write_text(json.dumps(ROWS,indent=2)+'\n')
