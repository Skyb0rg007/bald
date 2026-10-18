#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""COFF debugger overlays after repeated contribution replacement."""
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

def table(path):
    data=path.read_bytes();pe_at=struct.unpack_from('<I',data,0x3c)[0]
    pointer,count=struct.unpack_from('<II',data,pe_at+12)
    optional=pe_at+24;size=struct.unpack_from('<H',data,pe_at+20)[0]
    headers=optional+size
    sections=[]
    for i in range(struct.unpack_from('<H',data,pe_at+6)[0]):
        at=headers+i*40
        name=data[at:at+8].rstrip(b'\0')
        virtual,rva,raw,offset=struct.unpack_from('<IIII',data,at+8)
        sections.append((name,rva,raw,offset))
    end=max([struct.unpack_from('<I',data,optional+60)[0],*[s[2]+s[3] for s in sections]])
    if not pointer:return [],end,len(data)
    assert pointer==end,(pointer,end)
    strings=data[pointer+count*18:]
    assert len(strings)==struct.unpack_from('<I',strings)[0]
    rows=[]
    for i in range(count):
        row=data[pointer+i*18:pointer+(i+1)*18]
        name=row[:8].rstrip(b'\0') if row[:4]!=b'\0'*4 else strings[struct.unpack_from('<I',row,4)[0]:].split(b'\0')[0]
        value,section,kind,storage,aux=struct.unpack_from('<IhHBB',row,8)
        assert aux==0
        if section>0:
            sec=sections[section-1]
            body=data[sec[3]+value:sec[3]+value+16]
            section_name=sec[0]
        else:body=b'';section_name=section
        rows.append((name,section_name,kind,storage,body,value))
    return rows,end,len(data)

class SymbolOverlays(unittest.TestCase):
    maxDiff=None
    def test_replacement_and_retirement(self):
        for target in ['i686','x86_64','aarch64']:
            with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='bald-coff-overlay-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
                    return r.stderr.decode(errors='replace')
                cc=['clang','-target',target+'-pc-windows-msvc','-O0','-ffunction-sections','-fdata-sections','-c']
                (d/'constants.s').write_text('.globl always_absolute_long_name\n.set always_absolute_long_name,17\n')
                run(['clang','-target',target+'-pc-windows-msvc','-c','constants.s','-o','constants.obj'])
                (d/'fixed.c').write_text('int run(void); __declspec(noinline) static int duplicate_local_long_function(void){return 5;} int entry(void){return run()+duplicate_local_long_function();}')
                run([*cc,'fixed.c','-o','fixed.obj'])
                flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/timestamp:0','/safeseh:no','/opt:noref','/debug:symtab','constants.obj','fixed.obj','edit.obj']
                for step,nops in enumerate([0,0,1200,1800,0,2500,2500,0,0]):
                    extras=''.join(f'int additional_global_long_name_{i}={step+i};' for i in range([0,0,2,0,1,2,2,0,0][step]))
                    code=f'volatile int data_value={step+3}; volatile int *pointer_to_data=&data_value; __declspec(noinline) static int duplicate_local_long_function(void){{__asm__ __volatile__(".rept {nops}\\n nop\\n.endr");return {step+7};}} int run(void){{return duplicate_local_long_function()+*pointer_to_data;}}'+extras+'int end_of_data[0] __attribute__((section(".data"))) = {}; '
                    (d/'edit.c').write_text(code);run([*cc,'edit.c','-o','edit.obj'])
                    log=run([*flags,'/out:out.exe'])
                    run([*flags,'/out:scratch/out.exe'],True)
                    if step:self.assertIn('patch-link:',log)
                    if step in [1,6,8] and target!='i686':self.assertIn('pe-symbols-fixed:',log)
                    if step==2:self.assertIn('pe-symbols-refresh:',log)
                    old,end,length=table(d/'out.exe');fresh,_,_=table(d/'scratch/out.exe')
                    self.assertEqual(sorted(row[:4] for row in old),sorted(row[:4] for row in fresh))
                    # Both objects define the same private name. Their own
                    # bodies, rather than their shared spelling, identify them.
                    self.assertEqual([row[4][:8] for row in old if b'duplicate_local' in row[0]],[row[4][:8] for row in fresh if b'duplicate_local' in row[0]])
                    self.assertEqual([row[4][:4] for row in old if b'additional_global' in row[0] or row[0].endswith(b'data_value')],[row[4][:4] for row in fresh if b'additional_global' in row[0] or row[0].endswith(b'data_value')])
                    for path in [d/'out.exe',d/'scratch/out.exe']:
                        for relocate in [False,True]:
                            result=pe.run(path,relocate=relocate)
                            self.assertIsNone(result.fault,result)
                            self.assertEqual(result.exit_code,2*step+15,result)
                    self.assertIn('null-link:',run([*flags,'/out:out.exe']))

    def test_direct_import_iat_aliases(self):
        for target,machine in [('i686','i386'),('x86_64','i386:x86-64'),('aarch64','arm64')]:
            with self.subTest(target=target),tempfile.TemporaryDirectory(prefix='bald-coff-imports-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
                (d/'kernel32.def').write_text('LIBRARY kernel32.dll\nEXPORTS\n GetLastError\n')
                run(['llvm-dlltool','-m',machine,'-d','kernel32.def','-l','kernel32.lib'])
                flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/fixed:no','/debug:symtab','edit.obj','kernel32.lib']
                for step in range(7):
                    declaration=('__declspec(dllimport) ' if step%2==0 else '')+'unsigned GetLastError(void);'
                    call='(int)GetLastError()+' if step else ''
                    (d/'edit.c').write_text(declaration+f'int entry(void){{__asm__ __volatile__(".rept {step*100}\\n nop\\n.endr");return {call}{step+7};}}')
                    run(['clang','-target',target+'-pc-windows-msvc','-O0','-ffunction-sections','-c','edit.c','-o','edit.obj'])
                    log=run([*flags,'/out:out.exe']);run([*flags,'/out:scratch/out.exe'],True)
                    if step:self.assertIn('patch-link:',log)
                    old,_,_=table(d/'out.exe');fresh,_,_=table(d/'scratch/out.exe')
                    semantic=lambda rows:sorted((name,b'<IAT>' if name.startswith(b'__imp_') else section,kind,storage) for name,section,kind,storage,_,_ in rows)
                    self.assertEqual(semantic(old),semantic(fresh))
                    for path in [d/'out.exe',d/'scratch/out.exe']:
                        image=pe.parse(path.read_bytes())
                        for name,section,_,_,_,value in table(path)[0]:
                            if name.startswith(b'__imp_'):
                                rva=next(s.rva for s in image.sections if s.name.encode()==section)+value
                                directory,size=image.directory(1);slots=[]
                                for at in range(directory,directory+size,20):
                                    source=next(s for s in image.sections if s.rva<=at<s.rva+len(s.raw))
                                    fields=struct.unpack_from('<5I',source.raw,at-source.rva)
                                    if fields[3]==0:break
                                    slots.append(fields[4])
                                self.assertIn(rva,slots,(name,rva,slots))
                        for relocate in ([False,True] if image.directory(5)[1] else [False]):
                            result=pe.run(path,relocate=relocate);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,step+7,result)

    def test_unchanged_alias_does_not_invent_debugger_symbols(self):
        with tempfile.TemporaryDirectory(prefix='bald-coff-alias-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
            cc=['clang','-target','x86_64-pc-windows-msvc','-O0','-ffunction-sections','-c']
            (d/'fixed.c').write_text('int run(void); int hook_a(void){return 23;} int entry(void){return run();}')
            run([*cc,'fixed.c','-o','fixed.obj'])
            flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/debug:symtab','fixed.obj','edit.obj']
            for step,nops in enumerate([0,1000,1000,2000]):
                (d/'edit.c').write_text(f'int hook(void);\n#pragma comment(linker,"/alternatename:hook=hook_a")\n int run(void){{__asm__ __volatile__(".rept {nops}\\n nop\\n.endr");return hook()+{step+7};}}')
                run([*cc,'edit.c','-o','edit.obj'])
                log=run([*flags,'/out:out.exe']);run([*flags,'/out:scratch/out.exe'],True)
                if step:self.assertIn('patch-link:',log)
                old,_,_=table(d/'out.exe');fresh,_,_=table(d/'scratch/out.exe')
                self.assertEqual(sorted(r[:4] for r in old),sorted(r[:4] for r in fresh))
                for path in [d/'out.exe',d/'scratch/out.exe']:
                    result=pe.run(path);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,step+30,result)

    def test_retained_comdat_provider(self):
        with tempfile.TemporaryDirectory(prefix='bald-coff-retained-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
                return r.stderr.decode(errors='replace')
            cc=['clang++','-target','x86_64-pc-windows-msvc','-O0','-ffunction-sections','-fdata-sections','-c']
            shared='__declspec(noinline) inline int shared_comdat(int x){return x+9;} '
            (d/'fixed.cpp').write_text(shared+'extern "C" int run(void); extern "C" int entry(void){return run()+shared_comdat(1);}')
            run([*cc,'fixed.cpp','-o','fixed.obj'])
            flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/timestamp:0','/debug:symtab','edit.obj','fixed.obj']
            for step in range(4):
                call='shared_comdat(0)-9+' if step%2==0 else ''
                (d/'edit.cpp').write_text(shared+f'extern "C" int run(void){{return {call}{step+7};}}')
                run([*cc,'edit.cpp','-o','edit.obj'])
                log=run([*flags,'/out:out.exe']);run([*flags,'/out:scratch/out.exe'],True)
                if step:self.assertIn('patch-link:',log)
                old,_,_=table(d/'out.exe');fresh,_,_=table(d/'scratch/out.exe')
                self.assertEqual(sorted(r[:4] for r in old),sorted(r[:4] for r in fresh))
                for path in [d/'out.exe',d/'scratch/out.exe']:
                    result=pe.run(path);self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,step+17,result)

    def test_symbol_policies_and_first_table(self):
        for mode in ['discard','retain']:
            with self.subTest(mode=mode),tempfile.TemporaryDirectory(prefix='bald-coff-policy-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                def run(args,fresh=False):
                    r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
                    return r.stderr.decode(errors='replace')
                (d/'keep.txt').write_text('new_long_symbol_name\n')
                policy=['-x'] if mode=='discard' else ['--retain-symbols-file=keep.txt']
                flags=[BINARY,'--no-fork','--stats','-m','i386pep','--disable-auto-import','--entry','entry','--subsystem','console','--no-insert-timestamp','/incremental','--no-gc-sections',*policy,'edit.obj']
                for step,nops in enumerate([0,0,1000,1000,0,0]):
                    extra='int new_long_symbol_name='+str(step+3)+';' if step in [1,2,3,5] else ''
                    (d/'edit.c').write_text(f'__declspec(noinline) static int local_function(void){{__asm__ __volatile__(".rept {nops}\\n nop\\n.endr");return {step+7};}} int entry(void){{return local_function();}}'+extra)
                    run(['clang','-target','x86_64-pc-windows-msvc','-O0','-ffunction-sections','-fdata-sections','-c','edit.c','-o','edit.obj'])
                    log=run([*flags,'-o','out.exe']);run([*flags,'-o','scratch/out.exe'],True)
                    if step:self.assertIn('patch-link:',log)
                    old,_,_=table(d/'out.exe');fresh,_,_=table(d/'scratch/out.exe')
                    self.assertEqual(sorted(r[:4] for r in old),sorted(r[:4] for r in fresh))
                    if mode=='discard':self.assertFalse(any(b'local_function' in r[0] for r in old))
                    if mode=='retain':self.assertEqual([r[0] for r in old],[b'new_long_symbol_name'] if extra else [])
                    for path in [d/'out.exe',d/'scratch/out.exe']:
                        result=pe.run(path)
                        self.assertIsNone(result.fault,result);self.assertEqual(result.exit_code,step+7,result)

if __name__=='__main__':unittest.main()
