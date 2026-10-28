#!/usr/bin/env python3
"""Differential regressions for the F692–F715 repair group; retain artifacts."""
import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess


def run(argv, ok=True, cwd=None):
    p = subprocess.run(list(map(str, argv)), cwd=cwd, capture_output=True,
                       env={**os.environ, 'BALD_CACHE': '0'}, timeout=120)
    if ok and p.returncode:
        raise AssertionError((argv, p.returncode, p.stderr.decode(errors='replace')))
    return p


def pe(path):
    b = path.read_bytes()
    p = struct.unpack_from('<I', b, 60)[0]
    count = struct.unpack_from('<H', b, p+6)[0]
    size = struct.unpack_from('<H', b, p+20)[0]
    sections = {}
    for i in range(count):
        name, virtual_size, rva, raw_size, at = struct.unpack_from('<8sIIII', b, p+24+size+40*i)
        sections[name.rstrip(b'\0').decode()] = (rva, b[at:at+raw_size], virtual_size)
    return struct.unpack_from('<I', b, p+40)[0], sections


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--bin-dir', type=Path, required=True)
    parser.add_argument('--reference-dir', type=Path, required=True)
    parser.add_argument('--out', type=Path, required=True)
    parser.add_argument('--only', default='')
    args = parser.parse_args()
    args.out = args.out.resolve(); args.out.mkdir(parents=True, exist_ok=True)
    bins = args.bin_dir.resolve(); refs = args.reference_dir.resolve(); out = args.out
    results = []
    def write(name, text):
        path = out/name; path.write_text(text); return path
    def asm(name, text, triple='x86_64-linux-gnu'):
        source = write(name+'.s', text); obj = source.with_suffix('.o')
        run(['llvm-mc', '-triple='+triple, '-filetype=obj', source, '-o', obj]); return obj
    def link(flavor, values, name, candidate=True, ok=True):
        exe = bins/('bald-pe' if flavor=='lld-link' or 'i386pep' in values else 'bald-wasm' if flavor=='wasm-ld' else 'bald-elf')
        if candidate:
            aliases=out/('aliases-'+exe.name); aliases.mkdir(exist_ok=True)
            alias=aliases/flavor
            if not alias.exists(): alias.symlink_to(exe)
            exe=[alias]
        else: exe=[refs/flavor if flavor!='ld' else '/usr/bin/ld']
        target = out/((('b-' if candidate else 'r-')+name))
        command = [*exe, *values, '/out:'+str(target)] if flavor=='lld-link' else [*exe, *values, '-o',target]
        p = run(command, ok=ok, cwd=out)
        return target, p
    def test(name):
        return not args.only or name in args.only.split(',')
    if test('F692'):
        for startup, subsystem in [('mainCRTStartup','console'),('WinMainCRTStartup','windows')]:
            source=write(startup+'.cpp', 'int '+startup+'(){return 0;}\n')
            obj=source.with_suffix('.obj'); run(['clang','--target=x86_64-windows-msvc','-c',source,'-o',obj])
            values=['/nodefaultlib','/subsystem:'+subsystem,obj]
            for explicit in [False,True]:
                options=values+(['/entry:'+startup] if explicit else [])
                b,_=link('lld-link',options,startup+str(explicit)+'.exe')
                r,_=link('lld-link',options,startup+str(explicit)+'.exe',False)
                assert pe(b)[0]==pe(r)[0]!=0
        results.append('F692')
    if test('F693'):
        for triple,text,offset in [('x86_64-windows-msvc','.text\n.globl main\nmain: movl $main, %eax\n ret\n',1),
                                  ('aarch64-windows-msvc','.text\n.globl main\nmain: .word main\n ret\n',0)]:
            obj=asm(triple,text,triple)
            options=['/nodefaultlib','/entry:main','/subsystem:console','/largeaddressaware:no',obj]
            b,_=link('lld-link',options,triple+'.exe');r,_=link('lld-link',options,triple+'.exe',False)
            for p in [b,r]:
                _,secs=pe(p); assert struct.unpack_from('<I',secs['.text'][1],offset)[0]==0x40001000
                assert ('.reloc' in secs) == triple.startswith('x86')
            if triple.startswith('x86'):
                b,p=link('ld',['-m','i386pep','-e','main','--image-base=0x140000000',obj],'overflow.exe',ok=False)
                assert p.returncode and b'ADDR32' in p.stderr
                negative=asm('negative-addr32','.text\n.globl main\nmain: .long main-0x2000\nret\n','x86_64-windows-msvc')
                b,_=link('ld',['-m','i386pep','-e','main','--image-base=0',negative],'negative-addr32.exe')
                r=out/'r-negative-addr32.exe';run(['x86_64-w64-mingw32-ld','-e','main','--image-base=0',negative,'-o',r])
                assert pe(b)[1]['.text'][1][:4]==pe(r)[1]['.text'][1][:4]
        results.append('F693')
    if test('F694'):
        objects=[]
        for name,code in [('lto-start','int extra(); int mainCRTStartup(){return extra();}'),('lto-extra','int extra(){return 42;}')]:
            source=write(name+'.cpp',code);obj=source.with_suffix('.obj')
            run(['clang','--target=x86_64-windows-msvc','-O1','-flto','-gcodeview','-g','-c',source,'-o',obj]);objects.append(obj)
        native=asm('lto-native','.data\n.globl _fltused\n_fltused: .long 0\n','x86_64-windows-msvc')
        for candidate in [True,False]:
            name=('b-' if candidate else 'r-')+'lto.pdb'
            image,_=link('lld-link',['/nodefaultlib','/subsystem:console','/debug','/entry:mainCRTStartup','/pdb:'+str(out/name),*objects,native],'lto.exe',candidate)
            modules=run(['llvm-pdbutil','dump','--modules',out/name]).stdout.decode()
            assert 'lto-start.obj' not in modules and 'lto-extra.obj' not in modules, modules
            assert image.name+'.lto.obj' in modules and '<lto:' not in modules, modules
        results.append('F694')
    if test('F706'):
        source=write('wasm.c','void entry(void){}\n');obj=source.with_suffix('.o')
        run(['clang','--target=wasm32','-c',source,'-o',obj])
        for value in ['', 'chosen']:
            for candidate in [True,False]:
                p,_=link('wasm-ld',['--no-entry','--export=entry','--soname='+value,obj], 'module.wasm',candidate)
                assert (value or p.name).encode() in p.read_bytes()
        results.append('F706')
    if test('F707'):
        for arch,body,reloc in [('riscv64','addi sp,sp,-16\n.cfi_def_cfa_offset 16\naddi sp,sp,16\nret','R_RISCV_32_PCREL'),('loongarch64','addi.d $sp,$sp,-16\n.cfi_def_cfa_offset 16\naddi.d $sp,$sp,16\njr $ra','R_LARCH_32_PCREL')]:
            source=write(arch+'-eh.s','.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo: .cfi_startproc\n'+body+'\n.cfi_endproc\n')
            obj=source.with_suffix('.o'); run([arch+'-linux-gnu-as',source,'-o',obj])
            b,_=link('ld',['-r',obj,obj],arch+'-eh.o')
            r=out/('r-'+arch+'-eh.o');run([arch+'-linux-gnu-ld','-r',obj,obj,'-o',r])
            for p in [b,r]:
                rels=run(['llvm-readelf','-r',p]).stdout.decode()
                assert rels.count(reloc)==1, rels
                assert '_NONE' in rels
        results.append('F707')
    if test('F709'):
        source=write('riscv-uleb.s','.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo:\n.Lb: call ext\n.Le: ret\n.section .debug_loclists,"",@progbits\n.uleb128 .Le-1-.Lb\n.byte 0\n')
        obj=source.with_suffix('.o');run(['riscv64-linux-gnu-as','-mrelax',source,'-o',obj])
        main_source=write('riscv-main.s','.globl _start,ext\n_start: call foo\next: ret\n')
        main=main_source.with_suffix('.o');run(['riscv64-linux-gnu-as',main_source,'-o',main])
        partial,_=link('ld.lld',['-r',obj,obj],'riscv-partial.o',False)
        for flavor in ['ld','ld.lld']:
            b,_=link(flavor,[partial,main],'riscv-uleb-'+flavor)
            dumped=run(['llvm-readelf','-x','.debug_loclists',b]).stdout.decode()
            assert '00000000' in dumped, dumped
        results.append('F709')
    if test('F708'):
        objs=[asm('discard'+str(i),'.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo: nop\nloc'+str(i)+': ret\n.data\n.quad loc'+str(i)+'\n') for i in [1,2]]
        for candidate in [True,False]:
            path,p=link('ld',['-r',*objs],'discard.o',candidate,False)
            assert p.returncode and b'discarded' in p.stderr and not path.exists()
            link('ld.lld',['-r',*objs],'discard-lld.o',candidate)
        results.append('F708')
    if test('F710'):
        source=write('deplibs.c','#pragma comment(lib, "missing_library_for_partial_link")\nint foo(void); int use(void){return foo();}\n')
        obj=source.with_suffix('.o'); run(['clang','-c',source,'-o',obj])
        for flavor in ['ld','ld.lld']:
            for candidate in [True,False]:
                p,_=link(flavor,['-r',obj],'deplibs-'+flavor+'.o',candidate)
                assert ' U foo' in run(['llvm-nm',p]).stdout.decode()
                assert '.deplibs' in run(['llvm-readelf','-SW',p]).stdout.decode()
        results.append('F710')
    if test('F711'):
        obj=asm('gc','.globl present\npresent: ret\n')
        for option in ['-e','-u']:
            for candidate in [True,False]:
                path,p=link('ld',['-r','--gc-sections',option,'missing',obj],'gc-bad'+option+'.o',candidate,False)
                assert p.returncode and b'root' in p.stderr and not path.exists()
                link('ld',['-r','--gc-sections',option,'present',obj],'gc-good'+option+'.o',candidate)
        results.append('F711')
    if test('F713'):
        obj=asm('markers','.section ms,"a",@progbits\n.long 1\n.text\n.quad __start_ms\n.quad __stop_ms\n')
        for flavor in ['ld','ld.lld']:
            for visibility in ['protected','hidden','default']:
                for candidate in [True,False]:
                    p,_=link(flavor,['-r','-z','start-stop-visibility='+visibility,obj],'markers-'+flavor+visibility+'.o',candidate)
                    symbols=run(['llvm-readelf','-s',p]).stdout.decode()
                    assert len(re.findall(r'DEFAULT\s+UND\s+__(?:start|stop)_ms',symbols))==2, symbols
        results.append('F713')
    (out/'report.json').write_text(json.dumps({'passed':results},indent=2)+'\n')
    print(json.dumps({'passed':results}))

if __name__=='__main__': main()
