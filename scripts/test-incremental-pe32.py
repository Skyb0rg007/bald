#!/usr/bin/env -S uv run --managed-python --script
# /// script
# requires-python = ">=3.13"
# dependencies = ["unicorn==2.1.4"]
# ///
"""PE32 contribution growth, first/retired base fixups, imports and guard tables."""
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

def offset(image,rva):
    section=next(section for section in image.sections if section.rva<=rva<section.rva+len(section.raw))
    return section.raw[rva-section.rva:]

def relocs(image):
    rva,size=image.directory(5)
    data=offset(image,rva)[:size] if size else b'';at=0;sites=[]
    while at<len(data):
        page,n=struct.unpack_from('<II',data,at);assert n>=8 and at+n<=len(data)
        for entry, in struct.iter_unpack('<H',data[at+8:at+n]):
            if entry>>12:sites.append((page+(entry&4095),entry>>12))
        at+=n
    return sites

class Pe32Tests(unittest.TestCase):
    def exercise(self,kind,debug=False):
        with tempfile.TemporaryDirectory(prefix='bald-pe32-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=90)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                return result.stderr.decode(errors='replace')
            def asm(name,code):
                (d/f'{name}.s').write_text('.def @feat.00; .scl 3; .type 0; .endef\n.globl @feat.00\n.set @feat.00,1\n'+code)
                run(['clang','-target','i686-pc-windows-msvc','-c',f'{name}.s','-o',f'{name}.obj'])
            asm('fixed','.text\n.globl _entry\n_entry:jmp _run\n.section .rdata,"dr"\n.p2align 2\n.space 4096,0x33\n')
            (d/'kernel32.def').write_text('LIBRARY kernel32.dll\nEXPORTS\n GetLastError\n')
            run(['llvm-dlltool','-m','i386','-d','kernel32.def','-l','kernel32.lib'])
            config=''
            if kind=='guard':
                config='.section .rdata,"dr"\n.p2align 2\n.globl __load_config_used\n__load_config_used:\n.long 0xac\n.zero 0x4c\n.long ___guard_fids_table,___guard_fids_count,___guard_flags\n.zero 12\n.long ___guard_iat_table,___guard_iat_count,___guard_longjmp_table,___guard_longjmp_count\n.zero 0x2c\n.long ___guard_eh_cont_table,___guard_eh_cont_count\n'
                asm('config',config)
            flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/fixed:no','fixed.obj','edit.obj','kernel32.lib',*(['config.obj','/guard:cf'] if kind=='guard' else [])]
            if debug:flags+=['/debug:full','/pdbaltpath:out.pdb']
            for step in range(8):
                pointer=kind=='cycles' and step%3!=0
                body=''
                if kind=='imports' and step:
                    body=('calll _GetLastError\n' if step%2 else 'calll *__imp__GetLastError\n')+f'addl ${step+7},%eax\n'
                elif pointer:body=f'movl _pointer,%eax\ncmpl $_run,%eax\njne 1f\nmovl ${step+7},%eax\n'
                else:body=f'movl ${step+7},%eax\n'
                body+=f'.rept {step*80}\n nop\n.endr\nret\n1:movl $-1,%eax\nret\n'
                data='.data\n.globl _pad\n_pad:.long 0\n'
                if pointer:data+='.globl _pointer\n_pointer:.long _run\n'
                extra=''
                if kind=='guard':
                    data+='targets:'+''.join(f'.long _target_{i}\n' for i in range(step+1))
                    extra=''.join(f'.def _target_{i}; .scl 2; .type 32; .endef\n.globl _target_{i}\n_target_{i}:ret\n' for i in range(step+1))
                asm('edit','.text\n.def _run; .scl 2; .type 32; .endef\n.globl _run\n_run:\n'+body+extra+data)
                log=run([*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])])
                run([*flags,'/out:scratch/out.exe',*(['/pdb:scratch/out.pdb'] if debug else [])],True)
                if step:self.assertIn('patch-link:',log)
                images=[]
                for file in ['out.exe','scratch/out.exe']:
                    path=d/file;image=pe.parse(path.read_bytes());images.append(image)
                    self.assertFalse(image.pe32plus)
                    for relocated in ([False,True] if image.directory(5)[1] else [False]):
                        result=pe.run(path,relocate=relocated)
                        self.assertIsNone(result.fault,(file,step,relocated,result))
                        self.assertEqual(result.exit_code,step+7,(file,step,relocated,result))
                    self.assertTrue(all(kind==3 for _,kind in relocs(image)))
                    if kind=='cycles':self.assertEqual(bool(relocs(image)),pointer,(file,step,relocs(image)))
                    if kind=='guard':
                        rva,size=image.directory(10);self.assertEqual(size,0xac)
                        config=offset(image,rva)
                        table,count=struct.unpack_from('<II',config,0x50)
                        self.assertEqual(count,step+3)
                        values=list(struct.unpack_from('<'+'I'*count,offset(image,table-image.image_base)))
                        self.assertEqual(values,sorted(set(values)))
                        entry=offset(image,image.entry)
                        self.assertEqual(entry[0],0xe9)
                        body_rva=image.entry+5+struct.unpack_from('<i',entry,1)[0]
                        for _ in range(8):
                            code=offset(image,body_rva)
                            if code[0]!=0xe9:break
                            body_rva+=5+struct.unpack_from('<i',code,1)[0]
                        self.assertEqual(body_rva%16,0,body_rva)
                self.assertEqual(pe.structure(d/'out.exe')['imports'],pe.structure(d/'scratch/out.exe')['imports'])
                self.assertIn('null-link:',run([*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])]))
                if debug:run(['llvm-pdbutil','dump','-summary','-section-headers','out.pdb'])
    def test_growth_and_fixup_retirement(self):
        for debug in [False,True]:
            with self.subTest(debug=debug):self.exercise('cycles',debug)
    def test_new_imports(self):
        for debug in [False,True]:
            with self.subTest(debug=debug):self.exercise('imports',debug)
    def test_guard_targets(self):self.exercise('guard')

    def test_noncall_relative_displacement_keeps_legacy_replay(self):
        with tempfile.TemporaryDirectory(prefix='bald-pe32-relative-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                return result.stderr.decode(errors='replace')
            def asm(name,text):
                (d/f'{name}.s').write_text(text)
                run(['clang','-target','i686-pc-windows-msvc','-c',f'{name}.s','-o',f'{name}.obj'])
            asm('target','.text\n.globl _target\n_target:.rept 4\n nop\n.endr\nmovl $7,%eax\nret\n')
            flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','target.obj','edit.obj']
            for step in range(8):
                asm('edit',f'.text\n.globl _entry\n_entry:movl $_ref,%ecx\nmovl (%ecx),%eax\nleal 4(%eax,%ecx),%eax\ncalll *%eax\naddl ${step},%eax\nret\n.data\n_ref:.long _target-.-{4 if step%2==0 else 0}\n')
                log=run([*flags,'/out:out.exe'])
                run([*flags,'/out:scratch/out.exe'],True)
                if step:self.assertIn('patch-link:',log)
                for name in ['out.exe','scratch/out.exe']:
                    for relocated in [False,True]:
                        result=pe.run(d/name,relocate=relocated)
                        self.assertIsNone(result.fault,result)
                        self.assertEqual(result.exit_code,7+step,result)

    def test_new_displaced_calls_preserve_canonical_bodies(self):
        for debug in [False,True]:
            with self.subTest(debug=debug), tempfile.TemporaryDirectory(prefix='bald-pe32-calls-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                def run(args,fresh=False):
                    result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                    return result.stderr.decode(errors='replace')
                def asm(name,text):
                    path=d/f'{name}.s'
                    if path.exists() and path.read_text()==text:return
                    path.write_text(text)
                    run(['clang','-target','i686-pc-windows-msvc','-c',f'{name}.s','-o',f'{name}.obj'])
                flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','target.obj','edit.obj',*(['/debug:full','/pdbaltpath:out.pdb'] if debug else [])]
                for step in range(8):
                    value=7+(step//3)%2
                    asm('target',f'.text\n.globl _target\n_target:.rept {4 if step<4 else 84}\n nop\n.endr\nmovl ${value},%eax\nret\n')
                    asm('edit',f'.text\n.globl _entry\n_entry:calll _target+{4 if step else 0}\naddl ${step},%eax\nret\n')
                    log=run([*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])])
                    run([*flags,'/out:scratch/out.exe',*(['/pdb:scratch/out.pdb'] if debug else [])],True)
                    if step and step!=4:self.assertIn('patch-link:',log)
                    for name in ['out.exe','scratch/out.exe']:
                        result=pe.run(d/name)
                        self.assertIsNone(result.fault,result)
                        self.assertEqual(result.exit_code,value+step,result)

    def test_first_initialized_sections(self):
        for debug in [False,True]:
            for initial_fixup in [False,True]:
                with self.subTest(debug=debug,initial_fixup=initial_fixup), tempfile.TemporaryDirectory(prefix='bald-pe32-sections-') as directory:
                    d=Path(directory);(d/'scratch').mkdir()
                    def run(args,fresh=False):
                        result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                        return result.stderr.decode(errors='replace')
                    def asm(name,text):
                        (d/f'{name}.s').write_text(text)
                        run(['clang','-target','i686-pc-windows-msvc','-c',f'{name}.s','-o',f'{name}.obj'])
                    asm('fixed','.text\n.globl _entry\n_entry:jmp _run\n'+('.long _entry\n' if initial_fixup else ''))
                    flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','fixed.obj','edit.obj',*(['/debug:full','/pdbaltpath:out.pdb'] if debug else [])]
                    for step,kind in enumerate(['none','data','both','read','none','both','none','both']):
                        body='';extra='';expected=7+step
                        if kind in ['data','both']:
                            body=f'movl _number,%eax\n';extra+=f'.data\n.globl _number\n_number:.long {expected}\n'
                        if kind in ['read','both']:
                            body+=('addl' if body else 'movl')+' _readonly,%eax\n';extra+=f'.section .rdata,"dr"\n.globl _readonly\n_readonly:.long {expected}\n'
                        if not body:body=f'movl ${expected},%eax\n'
                        asm('edit','.text\n.globl _run\n_run:'+body+'ret\n'+extra)
                        log=run([*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])])
                        run([*flags,'/out:scratch/out.exe',*(['/pdb:scratch/out.pdb'] if debug else [])],True)
                        if step:self.assertIn('patch-link:',log)
                        for name in ['out.exe','scratch/out.exe']:
                            image=pe.parse((d/name).read_bytes())
                            for relocated in ([False,True] if image.directory(5)[1] else [False]):
                                result=pe.run(d/name,relocate=relocated)
                                self.assertIsNone(result.fault,result)
                                self.assertEqual(result.exit_code,expected*(2 if kind=='both' else 1),result)
                        self.assertIn('null-link:',run([*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])]))
                        if debug:run(['llvm-pdbutil','dump','-summary','-section-headers','-symbols','out.pdb'])

    def test_packed_use_counts_spill_then_keep_patching(self):
        with tempfile.TemporaryDirectory(prefix='bald-pe32-spill-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                return result.stdout.decode(errors='replace'),result.stderr.decode(errors='replace')
            cc=['clang','-target','i686-pc-windows-msvc','-O0','-g','-gcodeview','-ffunction-sections','-fdata-sections','-c']
            (d/'fixed.c').write_text('int run(void); int entry(void){return run();}')
            run([*cc,'fixed.c','-o','fixed.obj'])
            flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/debug:full','/pdbaltpath:out.pdb','fixed.obj','edit.obj']
            for step in range(4):
                count=1 if step<2 else 1100
                decl=''.join(f'struct S_{i} {{int a_{i}; int b;}}; static volatile struct S_{i} s_{i};\n' for i in range(count))
                body=''.join(f's_{i}.a_{i}={step+7};' for i in range(count))
                (d/'edit.c').write_text(decl+f'int run(void){{{body}return s_{count-1}.a_{count-1};}}')
                run([*cc,'edit.c','-o','edit.obj'])
                _,log=run([*flags,'/out:out.exe','/pdb:out.pdb'])
                run([*flags,'/out:scratch/out.exe','/pdb:scratch/out.pdb'],True)
                if step:self.assertIn('patch-link:',log)
                if step==1:self.assertIn('pe-narrow:',log)
                if step<2:
                    self.assertFalse((d/'cache.pe-incr.types').exists())
                    self.assertFalse((d/'cache.pe-patch').exists())
                else:self.assertTrue((d/'cache.pe-incr.types').exists())
                for name in ['out.exe','scratch/out.exe']:
                    for relocated in [False,True]:
                        result=pe.run(d/name,relocate=relocated)
                        self.assertIsNone(result.fault,result)
                        self.assertEqual(result.exit_code,step+7,result)
                text,_=run(['llvm-pdbutil','dump','-summary','-types','-section-headers','out.pdb'])
                self.assertIn(f'S_{count-1}',text)
                _,log=run([*flags,'/out:out.exe','/pdb:out.pdb'])
                self.assertIn('null-link:',log)

    def test_four_byte_initializer_spares(self):
        for debug in [False,True]:
            with self.subTest(debug=debug), tempfile.TemporaryDirectory(prefix='bald-pe32-inits-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                def run(args,fresh=False):
                    result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                    return result.stderr.decode(errors='replace')
                cc=['clang','-target','i686-pc-windows-msvc','-O0',*(['-g','-gcodeview'] if debug else []),'-ffunction-sections','-fdata-sections','-c']
                (d/'fixed.c').write_text('typedef void(*init)(void); int total;\n#pragma section(".CRT$XCA",read)\n#pragma section(".CRT$XCZ",read)\n__declspec(allocate(".CRT$XCA")) init first_init=0;\n__declspec(allocate(".CRT$XCZ")) init last_init=0;\nint entry(void){for(init*i=&first_init+1;i<&last_init;i++)if(*i)(*i)();return total;}')
                run([*cc,'fixed.c','-o','fixed.obj'])
                flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','fixed.obj','edit.obj',*(['/debug:full','/pdbaltpath:out.pdb'] if debug else [])]
                for step,count in enumerate([0,1,3,2,0,4,1,5]):
                    code='extern int total;\n#pragma section(".CRT$XCU",read)\n'
                    code+=''.join(f'static void init_{i}(void){{total+={i+1};}} __declspec(allocate(".CRT$XCU")) __attribute__((used)) static void(*init_entry_{i})(void)=init_{i};\n' for i in range(count))
                    (d/'edit.c').write_text(code+'int peer(void){return 0;}')
                    run([*cc,'edit.c','-o','edit.obj'])
                    log=run([*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])])
                    run([*flags,'/out:scratch/out.exe',*(['/pdb:scratch/out.pdb'] if debug else [])],True)
                    if step:self.assertIn('patch-link:',log)
                    for name in ['out.exe','scratch/out.exe']:
                        for relocated in [False,True]:
                            result=pe.run(d/name,relocate=relocated)
                            self.assertIsNone(result.fault,result)
                            self.assertEqual(result.exit_code,count*(count+1)//2,result)
                    if debug:run(['llvm-pdbutil','dump','-summary','-section-headers','-symbols','out.pdb'])

    def test_first_and_replaced_data_keep_absolute_alignment(self):
        for first in [False,True]:
            for debug in [False,True]:
                with self.subTest(first=first,debug=debug), tempfile.TemporaryDirectory(prefix='bald-pe32-alignment-') as directory:
                    d=Path(directory);(d/'scratch').mkdir()
                    def run(args,fresh=False):
                        result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                        return result.stderr.decode(errors='replace')
                    def asm(name,text):
                        (d/f'{name}.s').write_text(text)
                        run(['clang','-target','i686-pc-windows-msvc','-c',f'{name}.s','-o',f'{name}.obj'])
                    asm('fixed','.text\n.globl _entry\n_entry:jmp _run\n')
                    flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','fixed.obj','edit.obj',*(['/debug:full','/pdbaltpath:out.pdb'] if debug else [])]
                    for step,power in enumerate([2,13,4,13]):
                        if first and not step:body='movl $7,%eax\nret\n';data=''
                        else:
                            body=f'movl $_value,%eax\ntestl ${(1<<power)-1},%eax\njne 1f\nmovl (%eax),%eax\nret\n1:movl $-1,%eax\nret\n'
                            data=f'.data\n.p2align {power}\n.globl _value\n_value:.long {step+7}\n'
                        asm('edit','.text\n.globl _run\n_run:'+body+data)
                        log=run([*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])])
                        run([*flags,'/out:scratch/out.exe',*(['/pdb:scratch/out.pdb'] if debug else [])],True)
                        if step:self.assertIn('patch-link:',log)
                        for name in ['out.exe','scratch/out.exe']:
                            image=pe.parse((d/name).read_bytes())
                            for relocated in ([False,True] if image.directory(5)[1] else [False]):
                                result=pe.run(d/name,relocate=relocated)
                                self.assertIsNone(result.fault,result)
                                self.assertEqual(result.exit_code,step+7,result)
                        if debug:run(['llvm-pdbutil','dump','-summary','-section-headers','-symbols','out.pdb'])

    def test_coff_overlays_refresh_after_body_growth(self):
        for dwarf in [False,True]:
            with self.subTest(dwarf=dwarf), tempfile.TemporaryDirectory(prefix='bald-pe32-overlay-') as directory:
                d=Path(directory);(d/'scratch').mkdir()
                def run(args,fresh=False):
                    result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
                    self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                    return result.stdout.decode(errors='replace'),result.stderr.decode(errors='replace')
                flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/timestamp:0','/debug:dwarf,nosymtab' if dwarf else '/debug:symtab','edit.obj']
                for step,nops in enumerate([0,0,1000,1000]):
                    code=f'__declspec(noinline) static int helper(void){{__asm__ __volatile__(".rept {nops}\\n nop\\n.endr");return {step+7};}} int entry(void){{return helper();}}'
                    (d/'edit.c').write_text(code)
                    run(['clang','-target','i686-pc-windows-msvc','-O0',*(['-g','-gdwarf'] if dwarf else []),'-ffunction-sections','-fdata-sections','-c','edit.c','-o','edit.obj'])
                    _,log=run([*flags,'/out:out.exe'])
                    run([*flags,'/out:scratch/out.exe'],True)
                    self.assertTrue((d/'cache.pe-incr').exists())
                    if step==2 and not dwarf:self.assertIn('patch-link:',log)
                    if not dwarf and step in [1,3]:self.assertIn('patch-link:',log)
                    for name in ['out.exe','scratch/out.exe']:
                        result=pe.run(d/name)
                        self.assertIsNone(result.fault,result)
                        self.assertEqual(result.exit_code,step+7,result)
                    if 'patch-link:' not in log:self.assertEqual((d/'out.exe').read_bytes(),(d/'scratch/out.exe').read_bytes())
                    symbols=[]
                    for name in ['out.exe','scratch/out.exe']:
                        text,_=run(['llvm-readobj','--symbols',name]);symbols.append('\n'.join(line for line in text.splitlines() if not line.startswith('File:')))
                    self.assertEqual(*[ '\n'.join(line for line in table.splitlines() if not line.strip().startswith('Value:')) for table in symbols])

    def test_codeview_growth(self):
        with tempfile.TemporaryDirectory(prefix='bald-pe32-cv-') as directory:
            d=Path(directory);(d/'scratch').mkdir()
            def run(args,fresh=False):
                result=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1',DEBUGINFOD_URLS=''),capture_output=True,timeout=90)
                self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
                return result.stderr.decode(errors='replace')
            cc=['clang','-target','i686-pc-windows-msvc','-O0','-g','-gcodeview','-ffunction-sections','-fdata-sections','-c']
            (d/'fixed.c').write_text('int run(void); int entry(void){return run();}')
            run([*cc,'fixed.c','-o','fixed.obj'])
            flags=[BINARY,'--no-fork','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/debug:full','/pdbaltpath:out.pdb','fixed.obj','edit.obj']
            for step in range(8):
                code='struct State { int a; int tail['+str(max(1,step))+']; }; static volatile struct State state; int run(void){ __asm__ __volatile__(".rept '+str(max(0,step-1)*80)+'\\n nop\\n.endr"); state.a='+str(step+7)+'; return state.a; }'
                (d/'edit.c').write_text(code);run([*cc,'edit.c','-o','edit.obj'])
                log=run([*flags,'/out:out.exe','/pdb:out.pdb'])
                run([*flags,'/out:scratch/out.exe','/pdb:scratch/out.pdb'],True)
                if step:self.assertIn('patch-link:',log)
                if step==1:self.assertIn('pe-narrow:',log)
                for file in ['out.exe','scratch/out.exe']:
                    for relocated in [False,True]:
                        result=pe.run(d/file,relocate=relocated)
                        self.assertIsNone(result.fault,result)
                        self.assertEqual(result.exit_code,step+7,result)
                run(['llvm-pdbutil','dump','-summary','-section-headers','-symbols','out.pdb'])
                self.assertIn('null-link:',run([*flags,'/out:out.exe','/pdb:out.pdb']))

if __name__=='__main__':unittest.main()
