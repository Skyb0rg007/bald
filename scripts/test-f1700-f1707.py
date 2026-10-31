#!/usr/bin/env python3
"""Small command-line regressions for the F1700-F1707 LLD repairs."""
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile

binary = Path(sys.argv[1]).resolve()
def run(*args):
    p = sp.run(list(map(str,args)), stdout=sp.PIPE, stderr=sp.PIPE, text=True)
    assert p.returncode == 0, (args,p.stdout,p.stderr)
    return p.stdout
with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    Path('ld.lld').symlink_to(binary)
    Path('ld').symlink_to(binary)
    Path('lld-link').symlink_to(binary)
    def asm(name, text, triple='x86_64-unknown-linux-gnu'):
        Path(name+'.s').write_text(text)
        run('llvm-mc','-filetype=obj','-triple='+triple,name+'.s','-o',name+'.o')
        return name+'.o'
    obj=asm('exports','.text\n.globl DllMainCRTStartup,f\nDllMainCRTStartup: ret\nf: ret\n.globl absy\n.set absy,0x1234\n','x86_64-w64-mingw32')
    run('./ld.lld','-m','i386pep','--shared',obj,'-o','a.dll')
    exports=run('llvm-readobj','--coff-exports','a.dll')
    assert 'Name: absy' not in exports and 'Name: f' in exports
    run('./lld-link','/lldmingw','/dll','/noentry','/nodefaultlib',obj,'/out:mingw.dll')
    assert 'Name: absy' not in run('llvm-readobj','--coff-exports','mingw.dll')
    run('./ld','-m','i386pep','--shared',obj,'-o','gnu.dll')
    assert 'Name: absy' in run('llvm-readobj','--coff-exports','gnu.dll')
    libraries=['libpthread','libwinpthread','libcygwin','libmsys-2.0','libflang_rt.runtime','libFortran_main','libFortranRuntime','libFortranDecimal']
    for index,name in enumerate(libraries):
        member=asm(name,f'.text\n.globl sym{index}\nsym{index}: ret\n','x86_64-w64-mingw32')
        run('llvm-ar','rcs',name+'.a',member)
    obj=asm('runtime','.text\n.globl DllMainCRTStartup\nDllMainCRTStartup:\n'+''.join(f'call sym{i}\n' for i in range(8))+'ret\n','x86_64-w64-mingw32')
    run('./ld.lld','-m','i386pep','--shared',obj,*[name+'.a' for name in libraries],'-o','runtime.dll')
    exports=run('llvm-readobj','--coff-exports','runtime.dll')
    for i in range(8):
        assert (f'Name: sym{i}\n' in exports)==(i>=5),exports
    obj=asm('publics','.text\n.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad __RUNTIME_PSEUDO_RELOC_LIST__\n.quad __CTOR_LIST__\n','x86_64-w64-mingw32')
    for mode in [[], ['--incremental'], ['--incremental']]:
        run('./ld.lld','-m','i386pep',obj,'-e','mainCRTStartup','--pdb=c.pdb',*mode,'-o','publics.exe')
        publics=run('llvm-pdbutil','dump','-publics','c.pdb')
        assert '___RUNTIME_PSEUDO_RELOC_LIST' not in publics and '___CTOR_LIST__' not in publics
        rows=publics.splitlines()
        found=0
        for index,row in enumerate(rows):
            if '__RUNTIME_PSEUDO_RELOC_LIST' in row:
                assert 'function' not in rows[index+1], rows[index:index+2]
                found+=1
        assert found==2, publics
    obj=asm('large','.text\n.globl _start\n_start: ret\n.section .ltext.a,"ax"\nret\n.section .ltext.b,"ax"\nret\n')
    run('./ld.lld',obj,'-o','large')
    sections=run('llvm-readobj','--sections','large')
    assert 'Name: .ltext (' in sections and 'Name: .ltext.a' not in sections
    Path('k.def').write_text('LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n')
    run('llvm-dlltool','-m','i386','-d','k.def','-l','k.a')
    obj=asm('import','.text\n.globl _mainCRTStartup\n_mainCRTStartup: pushl $3\ncall *__imp__ExitProcess@4\n','i686-w64-mingw32')
    run('./ld.lld','-m','i386pe',obj,'k.a','-o','import.exe')
    run('./lld-link','/lldmingw','/entry:mainCRTStartup','/subsystem:console','/nodefaultlib',obj,'k.a','/out:import-link.exe')
    gnu=sp.run(['./ld','-m','i386pe',obj,'k.a','-o','gnu-import.exe'],capture_output=True,text=True)
    assert gnu.returncode != 0 and '__imp__ExitProcess@4' in gnu.stderr
    # A valid CIE followed by a dead FDE naming either an undefined or absolute PC.
    cie='.section .eh_frame,"a",@progbits\n.Lcie:\n.long .Lcend-.Lbody\n.Lbody:\n.long 0\n.byte 1\n.asciz "zR"\n.uleb128 1\n.sleb128 -8\n.byte 16\n.uleb128 1\n.byte 0x1b\n.p2align 3\n.Lcend:\n.long .Lfend-.Lfbody\n.Lfbody:\n.long .-.Lcie\n.long target-.\n.long 1\n.uleb128 0\n.p2align 3\n.Lfend:\n'
    for kind,definition in [('undefined',''),('absolute','.globl target\n.set target,0x1000\n')]:
        obj=asm(kind,'.text\n.globl _start\n_start: ret\n'+definition+cie)
        for mode in [[], ['-pie'], ['-shared']]:
            run('./ld.lld',*mode,'--eh-frame-hdr',obj,'-o',kind)
    mixed=cie+cie[cie.index('.long .Lfend-'):].replace('.Lfend','.Lfend2').replace('.Lfbody','.Lfbody2').replace('target-.','_start-.')
    obj=asm('mixed','.text\n.globl _start\n_start: ret\n'+mixed)
    run('./ld.lld','--eh-frame-hdr',obj,'-o','mixed')
    obj=asm('live-reference','.text\n.globl _start\n_start: call target\nret\n'+cie)
    rejected=sp.run(['./ld.lld',obj,'-o','live-reference'],capture_output=True,text=True)
    assert rejected.returncode != 0 and 'target' in rejected.stderr
    # Constructor head and tail must surround ordinary contributions regardless of CLI order.
    for name,value in [('crtbeginS',1),('middle',2),('crtendS',3)]:
        asm(name,'.text\n'+('.globl _start\n_start: ret\n' if name=='middle' else '')+'.section .ctors,"aw"\n.quad '+str(value)+'\n')
    run('./ld.lld','crtendS.o','middle.o','crtbeginS.o','-o','ctors')
    run('llvm-objcopy','--dump-section','.ctors=ctors.bin','ctors')
    assert Path('ctors.bin').read_bytes()==b''.join(v.to_bytes(8,'little') for v in [1,2,3])
print('F1700-F1704, F1706-F1707 CLI regressions passed (F1705 covered by parser test)')
