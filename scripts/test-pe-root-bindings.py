#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""Entry, export, CFG and local import roots follow changed definitions."""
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
CONTROL=str(Path(sys.argv.pop(1)).resolve())

class RootBindings(unittest.TestCase):
    def exercise(self, guard=False, pdb=False, local=False, alias=False):
        for target in ['i686','x86_64','aarch64']:
            with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='bald-pe-root-') as directory:
                d=Path(directory);(d/'scratch').mkdir();x86=target=='i686';arm=target=='aarch64';pre='_' if x86 else '';word='.long' if x86 else '.quad'
                def run(args,fresh=False):
                    result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=90)
                    self.assertEqual(result.returncode,0,result.stderr.decode());return result.stderr.decode()
                def asm(name,text):
                    (d/(name+'.s')).write_text(text);run(['clang','-target',target+'-pc-windows-msvc','-c',name+'.s','-o',name+'.obj'])
                (d/'helper.c').write_text(('__declspec(dllimport) ' if local else '')+('extern volatile int alias[]; int entry(void); void *root=entry; int helper(void){return alias[0];}' if alias else 'extern volatile int data[]; int entry(void); void *root=entry; int helper(void){return data[0];}'))
                run(['clang','-target',target+'-pc-windows-msvc','-O1','-g','-gcodeview','-c','helper.c','-o','helper.obj'])
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','/export:entry,@1','/export:renamed=data,@7,DATA','entry.obj','data.obj','helper.obj']
                if alias:flags+=['/alternatename:'+pre+'alias='+pre+'data','/alternatename:'+pre+'entry_alias='+pre+'entry','/export:body=entry_alias,@9']
                if alias:flags[flags.index('/export:renamed=data,@7,DATA')]='/export:renamed=alias,@7,DATA'
                if pdb:flags+=['/debug:full','/pdb:out.pdb','/pdbaltpath:out.pdb']
                if guard:
                    flags+=['/guard:cf','config.obj']
                    asm('config',f'.section .rdata$config,"dr"\n.p2align 3\n.globl {pre}_load_config_used\n{pre}_load_config_used:.long {0x5c if x86 else 0x98}\n.zero {0x4c if x86 else 0x7c}\n{word} {pre}__guard_fids_table,{pre}__guard_fids_count\n.long {pre}__guard_flags\n'+('' if x86 else '.zero 4\n'))
                for step in range(6):
                    code=f'bl {pre}helper\nldp x29,x30,[sp],#16\nret' if arm else (f'call {pre}helper\nret' if x86 else f'subq $40,%rsp\ncall {pre}helper\naddq $40,%rsp\nret')
                    if arm:code='stp x29,x30,[sp,#-16]!\n'+code
                    # CFG admits typed function definitions, not every executable label.
                    asm('entry',f'.def @feat.00;.scl 3;.type 0;.endef\n.globl @feat.00\n.set @feat.00,2048\n.text\n.def {pre}entry;.scl 2;.type 32;.endef\n.globl {pre}entry\n{pre}entry:\n.rept {2048*step}\nnop\n.endr\n{code}\n')
                    asm('data',f'.data\n.globl {pre}data\n{pre}data:.long {40+step}\n.zero {4096*step}\n')
                    log=run([BINARY,*flags,'/out:out.exe'])
                    if step:self.assertIn('patch-link:',log,log)
                    fresh_flags=['/pdb:scratch/control.pdb' if f.startswith('/pdb:') else f for f in flags]
                    run([CONTROL,*fresh_flags,'/out:scratch/control.exe'],True)
                    for path in ['out.exe','scratch/control.exe']:
                        image=pe.parse((d/path).read_bytes())
                        def read(rva,size):
                            for section in image.sections:
                                if section.rva<=rva and rva+size<=section.rva+len(section.raw):return section.raw[rva-section.rva:rva-section.rva+size]
                            self.fail(('unmapped',path,rva,size))
                        exports,_=image.directory(0);header=read(exports,40)
                        base=struct.unpack_from('<I',header,16)[0];table=struct.unpack_from('<I',header,28)[0]
                        entry_rva=struct.unpack('<I',read(table+4*(1-base),4))[0]
                        data_rva=struct.unpack('<I',read(table+4*(7-base),4))[0]
                        raw=(d/path).read_bytes();optional=struct.unpack_from('<I',raw,0x3c)[0]+24
                        self.assertEqual(entry_rva,struct.unpack_from('<I',raw,optional+16)[0])
                        self.assertEqual(struct.unpack('<I',read(data_rva,4))[0],40+step)
                        if guard:
                            config,_=image.directory(10);config=read(config,0x5c if x86 else 0x98)
                            pointer,count=struct.unpack_from('<II' if x86 else '<QQ',config,0x50 if x86 else 0x80)
                            base_address=struct.unpack_from('<I' if x86 else '<Q',raw,optional+(28 if x86 else 24))[0]
                            targets=struct.unpack('<'+'I'*count,read(pointer-base_address,4*count))
                            self.assertIn(entry_rva,targets)
                            self.assertEqual(list(targets),sorted(set(targets)))
                        for rebased in [False,True]:
                            result=pe.run(d/path,relocate=rebased);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,40+step,result)
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

    def test_entry_and_export_roots(self):self.exercise()
    def test_entry_and_export_roots_with_pdb(self):self.exercise(pdb=True)
    def test_guard_named_roots(self):self.exercise(guard=True)
    def test_local_import_pointer_roots(self):self.exercise(local=True)
    def test_combined_roots(self):self.exercise(guard=True,pdb=True,local=True)
    def test_alias_roots(self):self.exercise(alias=True)
    def test_alias_roots_with_pdb_and_guard(self):self.exercise(alias=True,guard=True,pdb=True)
    def test_alias_local_import_pointer_roots(self):self.exercise(alias=True,local=True)

    def test_private_weak_absolute_defaults_are_local_to_the_changed_owner(self):
        for target in ['i686','x86_64','aarch64']:
            with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='bald-private-weak-') as directory:
                d=Path(directory);(d/'scratch').mkdir();pre='_' if target=='i686' else ''
                def run(args,fresh=False):
                    result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(result.returncode,0,result.stderr.decode());return result.stderr.decode()
                code='adrp x0,slot\nldr w0,[x0,:lo12:slot]\nret' if target=='aarch64' else 'movl slot(%rip),%eax\nret' if not pre else 'movl $slot,%eax\nmovl (%eax),%eax\nret'
                (d/'edit.s').write_text(f'.text\n.globl {pre}entry\n{pre}entry:{code}\n.section .rdata,"dr"\nslot:.long {pre}weak\n.data\n{'.long' if pre else '.quad'} {pre}entry\n.weak {pre}weak\n')
                run(['clang','-target',target+'-pc-windows-msvc','-c','edit.s','-o','seed.obj'])
                original=(d/'seed.obj').read_bytes();table,count=struct.unpack_from('<II',original,8)
                fallback=None;index=0
                while index<count:
                    at=table+index*18;storage=original[at+16];aux=original[at+17]
                    if storage==105:fallback=struct.unpack_from('<I',original,at+18)[0]
                    index+=1+aux
                self.assertIsNotNone(fallback)
                flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','edit.obj']
                for step in range(6):
                    data=bytearray(original);at=table+fallback*18
                    struct.pack_into('<I',data,at+8,40+step);data[at+16]=3
                    (d/'edit.obj').write_bytes(data)
                    log=run([BINARY,*flags,'/out:out.exe'])
                    run([CONTROL,*flags,'/out:scratch/control.exe'],True)
                    for path in ['out.exe','scratch/control.exe']:
                        for rebased in [False,True]:
                            result=pe.run(d/path,relocate=rebased)
                            self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,40+step,result)
                    if step:self.assertIn('patch-link:',log,log)
                    self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe']))

if __name__=='__main__':unittest.main()
