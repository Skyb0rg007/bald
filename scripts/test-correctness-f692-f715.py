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
    option_evidence = []
    def write(name, text):
        path = out/name; path.write_text(text); return path
    def asm(name, text, triple='x86_64-linux-gnu'):
        source = write(name+'.s', text); obj = source.with_suffix('.o')
        run(['llvm-mc', '-triple='+triple, '-filetype=obj', source, '-o', obj]); return obj
    def link(flavor, values, name, candidate=True, ok=True):
        exe = bins/('bald-pe' if flavor=='lld-link' or 'i386pep' in values else 'bald-macho' if flavor=='ld64.lld' else 'bald-wasm' if flavor=='wasm-ld' else 'bald-elf')
        if candidate:
            aliases=out/('aliases-'+exe.name); aliases.mkdir(exist_ok=True)
            alias=aliases/flavor
            if not alias.exists(): alias.symlink_to(exe)
            exe=[alias]
        else: exe=[refs/flavor if flavor!='ld' else '/usr/bin/ld']
        target = out/((('b-' if candidate else 'r-')+name))
        target.unlink(missing_ok=True)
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
    def compiler_link(cc, values, path, candidate):
        aliases=out/'compiler-bald-ld';aliases.mkdir(exist_ok=True)
        alias=aliases/'ld'
        if not alias.exists():alias.symlink_to(bins/'bald-elf')
        run([cc,*(['-B'+str(aliases)] if candidate else []),*values,'-o',path])
    if test('F695'):
        run(['python3',Path(__file__).with_name('test-correctness-f695-pe-dwarf.py'),
             '--bin-dir',bins,'--reference-dir',refs,'--out',out/'pe-dwarf'])
        results.append('F695')
    if test('F696'):
        library=write('ifunc-library.c','extern int mfn(int); int library_call(void){return mfn(2);}')
        main=write('ifunc-main.c','#include <stdio.h>\nstatic int impl(int x){return x*100;} static void *resolver(void){return (void*)impl;} int mfn(int) __attribute__((ifunc("resolver"))); int library_call(void); int (*volatile fp)(int)=mfn; int main(void){printf("%d %d\\n",library_call(),fp(1));}')
        cc='powerpc64-linux-gnu-gcc'
        run([cc,'-O2','-fPIC','-shared',library,'-o',out/'libifunc.so'])
        for pie in [False,True]:
            for candidate in [True,False]:
                path=out/(('b-' if candidate else 'r-')+'ifunc'+str(pie))
                compiler_link(cc,['-O2',*(['-fPIE','-pie'] if pie else ['-fno-pie','-no-pie']),main,'-L'+str(out),'-lifunc','-Wl,-z,now'],path,candidate)
                for bind_now in [False,True]:
                    command=['qemu-ppc64-static','-L','/usr/powerpc64-linux-gnu','-E','LD_LIBRARY_PATH='+str(out)]
                    if bind_now:command+=['-E','LD_BIND_NOW=1']
                    assert run([*command,path]).stdout==b'200 100\n'
                symbols=run(['llvm-readelf','--dyn-syms',path]).stdout.decode()
                assert any('IFUNC' in line and line.endswith(' mfn') for line in symbols.splitlines()),symbols
        results.append('F696')
    if test('F697'):
        library=write('nocopy-library.c','int ld[4]={1,2,3,4}; int lf(int x){return x+ld[1];}')
        main=write('nocopy-main.c','#include <stdio.h>\nextern int ld[4]; int lf(int); int main(void){ld[2]=7;printf("%d %d\\n",ld[2]+ld[3],lf(1));}')
        for arch in ['powerpc','m68k','sh4']:
            cc=arch+'-linux-gnu-gcc-13'
            so=out/('libnocopy-'+arch+'.so');run([cc,'-O2','-fPIC','-shared',library,'-o',so])
            obj=out/('nocopy-'+arch+'.o');run([cc,'-O2','-fno-pic','-c',main,'-o',obj])
            for candidate in [True,False]:
                path=out/(('b-' if candidate else 'r-')+'nocopy-'+arch)
                compiler_link(cc,['-no-pie','-Wl,-z,nocopyreloc','-Wl,-z,now',obj,so],path,candidate)
                assert run(['qemu-'+('ppc' if arch=='powerpc' else arch)+'-static','-L','/usr/'+arch+'-linux-gnu',path]).stdout==b'11 3\n'
                relocs=run([arch+'-linux-gnu-readelf','-r',path]).stdout.decode()
                if arch=='powerpc': assert 'R_PPC_ADDR16_HA' in relocs and 'R_PPC_ADDR16_LO' in relocs and 'R_PPC_COPY' not in relocs
                else: assert '_COPY' in relocs
        results.append('F697')
    if any(test(issue) for issue in ['F698','F699','F700','F701','F702','F703','F704']):
        elf_obj=asm('options-elf','.globl _start\n_start: ret\n.section .note.GNU-stack,"",@progbits\n')
        coff_obj=asm('options-coff','.globl mainCRTStartup\nmainCRTStartup: ret\n','x86_64-windows-msvc')
        macho_obj=asm('options-macho','.globl _main\n_main: ret\n','arm64-apple-macos13')
        write('libSystem.tbd','--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /usr/lib/libSystem.B.dylib\nexports: [ { archs: [ arm64 ], symbols: [] } ]\n...\n')
        macho=['-arch','arm64','-platform_version','macos','13','13',macho_obj,'-L',str(out),'-lSystem']
        coff=['/nodefaultlib','/entry:mainCRTStartup','/subsystem:console',coff_obj]
        mingw=['-m','i386pep','-e','mainCRTStartup',coff_obj]
        def check_options(issue,cases,success=None):
            for i,(flavor,base,options) in enumerate(cases):
                statuses=[]
                kinds=[]
                for candidate in [True,False]:
                    path,p=link(flavor,[*options,*base],issue+'-'+str(i)+('.exe' if flavor=='lld-link' else '.out'),candidate,False)
                    statuses.append(p.returncode==0)
                    if p.returncode==0:
                        data=path.read_bytes()
                        kinds.append(struct.unpack_from('<H',data,16)[0] if data[:4]==b'\x7fELF' else struct.unpack_from('<I',data,12)[0] if data[:4]==b'\xcf\xfa\xed\xfe' else data[:2])
                assert statuses[0]==statuses[1],(flavor,options,statuses,p.stderr)
                assert len(set(kinds))<=1,(flavor,options,kinds)
                option_evidence.append({'issue':issue,'driver':flavor,'options':options,'accepted':statuses[0]})
                if success is not None: assert statuses==[success,success],(flavor,options,statuses)
            results.append(issue)
    if test('F698'):
        check_options('F698', [('ld.lld',[elf_obj],[flag]) for flag in ['-cref','-branch-to-branch','-fortran-common','-time-trace','-gdb-index','-debug-names','-why-extract','-dependency-file','-thinlto-jobs','-print-gc-sections','-package-metadata','-export-dynamic-symbol']]
          + [('ld64.lld',macho+[ '-dylib'],[flag]) for flag in ['-verbose','--dylib','--static','--pie','-threads=1','-time-trace','-start-lib','-error-limit=1','-print-symbol-order=f']]
          + [('ld.lld',mingw,[flag]) for flag in ['--static','--dy','--dn','--call_shared','--non_shared','-large-address-aware','-threads','-error-limit','-fat-lto-objects']])
        for candidate in [True,False]:
            path,p=link('ld.lld',[elf_obj,'-error-limit=1'],'F698-short-entry',candidate)
            assert struct.unpack_from('<Q',path.read_bytes(),24)[0]==0
            assert b'rror-limit=1' in p.stderr
    if test('F699'):
        check_options('F699',[('ld64.lld',macho,options) for options in [['-Ur'],['--relocatable'],['-shared'],['-rpath=/opt/x'],['--gc-sections'],['-Bsymbolic'],['-z','now'],['--entry','_main'],['--as-needed'],['-soname','x'],['--whole-archive'],['-E'],['-N'],['-n'],['-q'],['--no-undefined'],['--build-id'],['--start-group'],['--defsym','x=1'],['-Ttext','0'],['--strip-all'],['-Bstatic'],['-nostdlib'],['-EL'],['--hash-style=gnu'],['--eh-frame-hdr'],['--emit-relocs'],['-dc'],['-G','0'],['-assert','definitions'],['--fatal-warnings'],['-wx'],['-hidden-l']]]
          + [(flavor,[elf_obj],options) for flavor in ['ld','ld.lld'] for options in [['-dylib'],['-bundle'],['-arch','x86_64'],['-dead_strip'],['/dll'],['/out:foreign-output'],['--subsystem','console'],['-all_load'],['-install_name','x'],['-macos_version_min','11.0'],['-headerpad','0x100'],['-exported_symbol','_x'],['-no_uuid'],['-why_live','_x'],['/subsystem:console'],['-flat_namespace'],['-pagezero_size'],['-stack_size'],['-search_paths_first']] if not (flavor=='ld' and options==['-arch','x86_64'])]
          + [('ld.lld',[elf_obj],['-ObjC'])] + [('lld-link',coff,options) for options in [['-o','missing-foreign-input'],['-z','now'],['-soname','missing-soname-input']]])
        # F1209 lets the name ld select Darwin grammar when its arguments and
        # input are Darwin. Compare that explicit route with the pinned Darwin
        # oracle; every other historical unsupported-membership row stays above.
        routed_obj=asm('options-macho-routed','.globl _main\n_main: ret\n','x86_64-apple-macos13')
        routed_system=write('libSystem-routed.tbd','--- !tapi-tbd-v3\narchs: [ x86_64 ]\nplatform: macosx\ninstall-name: /usr/lib/libSystem.B.dylib\nexports: [ { archs: [ x86_64 ], symbols: [] } ]\n...\n')
        routed=['-arch','x86_64','-platform_version','macos','13','13','-no_uuid',routed_obj,routed_system]
        reference,_=link('ld64.lld',routed,'F699-gnu-name-darwin',False)
        expected=struct.unpack_from('<4I',reference.read_bytes())
        assert expected[0]==0xfeedfacf and expected[1]==0x01000007 and expected[3]==2
        for backend in ['bald-macho','bald']:
            aliases=out/('aliases-F699-routed-'+backend);aliases.mkdir(exist_ok=True)
            alias=aliases/'ld'
            if not alias.exists():alias.symlink_to(bins/backend)
            target=out/('F699-gnu-name-'+backend)
            run([alias,*routed,'-o',target],cwd=out)
            assert struct.unpack_from('<4I',target.read_bytes())==expected
        option_evidence.append({'issue':'F699','driver':'ld','options':['-arch','x86_64'],
                                'oracle_driver':'ld64.lld','input_format':'Mach-O','accepted':True})
        for candidate in [True,False]:
            path,_=link('ld',['-ObjC',elf_obj],'F699-gnu-objc',candidate)
            assert struct.unpack_from('<H',path.read_bytes(),16)[0]==2
            path,_=link('ld64.lld',[*macho,'-i'],'F699-ignored-i',candidate)
            assert struct.unpack_from('<I',path.read_bytes(),12)[0]==2
            link('ld64.lld',[*macho,'-undefined','unknown-treatment'],'F699-undefined-treatment',candidate)
    if test('F700'):
        check_options('F700',[('lld-link',coff,[flag]) for flag in ['-noimplib=1','-nodbgdirmerge=1','--align:1','--entry:1','-align','-entry','-heap','-machine','-merge','-pdb','-i','-lfoo','--end-group','-###','--Xlink=-foo','/summary','-?base:0x140000000','/?base:0x140000000']],True)
        for candidate in [True,False]:
            _,p=link('lld-link',[*coff,'/WX','-newer-unknown-option'],'F700-fatal.exe',candidate,False)
            assert p.returncode
    if test('F701'):
        check_options('F701',[('ld.lld',[elf_obj],options) for options in [['--unique=1'],['--verbose=1'],['--compress-debug-sections'],['--compress-debug-sections',''],['--why-extract','not-a-file'],['--print-archive-stats','not-a-file'],['--lto-partitions','1'],['--thinlto-jobs','1'],['--thinlto-cache-dir','not-a-dir'],['--lto-obj-path','not-a-file'],['--thinlto-object-suffix-replace','x'],['--lto-sample-profile','not-a-file'],['--lto-cs-profile-file','not-a-file'],['--lto-basic-block-sections','x']]]
          + [('ld64.lld',macho+['-dylib'],options) for options in [['--verbose=1'],['--deduplicate-strings=1'],['--no-deduplicate-strings=1'],['--print-dylib-search=1'],['--warn-duplicate-rpath=1'],['--strict-auto-link=1'],['--error-limit','1'],['--threads','1'],['--read-workers','1'],['--print-symbol-order','not-a-file'],['--time-trace-granularity','1'],['--threads'],['--warn-dylib-install-name=1'],['--no-warn-dylib-install-name=1']]]
          + [('ld.lld',mingw,options) for options in [['--verbose=1'],['--thinlto-jobs','1'],['--thinlto-cache-dir','not-a-dir'],['--lto-sample-profile','not-a-file'],['--lto-cs-profile-file','not-a-file']]])
    if test('F702'):
        check_options('F702',[('ld.lld',[elf_obj],[flag]) for flag in ['-Map=','--why-extract=','--print-archive-stats=','--time-trace=','--dependency-file=']]
          + [('ld64.lld',macho+['-dylib'],[flag,'']) for flag in ['-map','-dependency_info','-order_file']]
          + [('ld.lld',mingw,[flag]) for flag in ['--Map=','--out-implib=']],True)
        for candidate in [True,False]:
            _,p=link('ld',[elf_obj,'-Map='],'F702-gnu-map',candidate)
            assert b'ignored' in p.stderr
    if test('F703'):
        check_options('F703',[('ld64.lld',macho+['-dylib'],[flag]) for flag in ['-Ofoo','-O1k','-O0x10','--threads=0x10','--time-trace-granularity=0x10']]
          + [('ld64.lld',macho+['-dylib'],['-O','foo']),('ld.lld',[elf_obj],['--time-trace-granularity=0x10'])])
        for candidate in [True,False]:
            link('ld.lld',[elf_obj,'--time-trace-granularity=-1'],'F703-negative-elf',candidate)
            link('ld64.lld',[*macho,'-dylib','--time-trace-granularity=-1','--read-workers=0x10'],'F703-llvm-macho',candidate)
    if test('F704'):
        for flavor in ['ld','ld.lld']:
            for shared in [False,True]:
                entries=[]
                for candidate in [True,False]:
                    path,p=link(flavor,[elf_obj,*(['-shared'] if shared else []),'-e',''],'F704-'+flavor+str(shared),candidate)
                    entries.append(struct.unpack_from('<Q',path.read_bytes(),24)[0])
                    assert b'entry symbol' not in p.stderr
                assert entries[0]==entries[1] if flavor=='ld' else all(entries)
        for candidate in [True,False]:
            _,p=link('ld64.lld',[*macho,'-e',''],'F704-macho',candidate,False)
            assert p.returncode
        results.append('F704')
    if test('F705'):
        entry=asm('low-base','.globl _start\n_start: ret\n.data\n.long 42\n')
        for option in ['-Ttext=0x1000','-Tdata=0x10','--section-start=.data=0x20']:
            for candidate in [True,False]:
                path,p=link('ld.lld',[option,entry],'low-base-'+option+'.out',candidate,False)
                assert p.returncode and b'smaller than image base' in p.stderr and not path.exists(),p.stderr
                link('ld.lld',['--image-base=0',option,entry],'low-base-explicit-'+option+'.out',candidate)
                link('ld',[option,entry],'low-base-gnu-'+option+'.out',candidate)
        results.append('F705')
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
    if test('F712'):
        cases=[('tls','.section .tt,"awT",@progbits\n.long 9\n','.section .tt,"aw",@progbits\n.long 9\n','incompatible section flags'),
               ('type','.section .xx,"a",@0x6fffff00\n.quad 1\n','.section .xx,"a",@progbits\n.quad 2\n','section type mismatch'),
               ('unknown','.section .xx,"a",@0x80000005\n.quad 1\n',None,'unknown section type')]
        entry=asm('section-start','.globl _start\n_start: ret\n')
        for name,left,right,diagnostic in cases:
            objects=[]
            for i,text in enumerate([left,right] if right else [left]):
                source=write(name+str(i)+'.s',text);obj=source.with_suffix('.o');run(['as',source,'-o',obj]);objects.append(obj)
            for mode in [[],['-r']]:
                for candidate in [True,False]:
                    path,p=link('ld.lld',[*mode,*objects,entry],name+str(bool(mode))+'.out',candidate,False)
                    assert p.returncode and diagnostic.encode() in p.stderr and not path.exists(),p.stderr
            if name=='tls':
                for candidate in [True,False]:link('ld',['-r',*objects],'tls-gnu.o',candidate)
        results.append('F712')
    if test('F714'):
        obj=asm('constructor-bounds','.section ms,"a",@progbits\n.long 1\n.text\n.quad __start_ms\n.quad __stop_ms\n')
        for visibility in ['protected','hidden','default']:
            for candidate in [True,False]:
                path,_=link('ld',['-Ur','-z','start-stop-visibility='+visibility,obj],'constructor-bounds-'+visibility+'.o',candidate)
                text=run(['llvm-readelf','-s',path]).stdout.decode()
                for symbol,value in [('__start_ms',0),('__stop_ms',4)]:
                    record=next(line for line in text.splitlines() if line.endswith(' '+symbol))
                    fields=record.split(); assert int(fields[1],16)==value and fields[-2]!='UND',record
                    assert visibility.upper() in record,record
        results.append('F714')
    if test('F715'):
        note=asm('old-id','.section .note.gnu.build-id,"a",@note\n.balign 4\n.long 4,4,3\n.asciz "GNU"\n.long 0x12345678\n')
        entry=asm('id-start','.globl _start\n_start: ret\n')
        for flavor in ['ld','ld.lld']:
            for mode in [[],['-r']]:
                for build in [[],['--build-id'],['--build-id=none']]:
                    for candidate in [True,False]:
                        path,_=link(flavor,[*mode,*build,note,note,entry],'ids-'+flavor+str(len(mode))+str(build)+'.out',candidate)
                        count=run(['llvm-readelf','-n',path]).stdout.count(b'Build ID:')
                        expected=(2 if flavor=='ld' and mode else 0)+int(build==['--build-id'])
                        assert count==expected,(flavor,mode,build,count,expected)
        script=write('claim-id.ld','SECTIONS { .text : { *(.text*) } .keptnotes : { *(.note.gnu.build-id) } }')
        for flavor in ['ld','ld.lld']:
            for candidate in [True,False]:
                path,_=link(flavor,['-T',script,note,note,entry],'ids-claimed-'+flavor,candidate)
                assert run(['llvm-readelf','-n',path]).stdout.count(b'Build ID:')==0
        results.append('F715')
    if test('F713'):
        obj=asm('markers','.section ms,"a",@progbits\n.long 1\n.text\n.quad __start_ms\n.quad __stop_ms\n')
        for flavor in ['ld','ld.lld']:
            for visibility in ['protected','hidden','default']:
                for candidate in [True,False]:
                    p,_=link(flavor,['-r','-z','start-stop-visibility='+visibility,obj],'markers-'+flavor+visibility+'.o',candidate)
                    symbols=run(['llvm-readelf','-s',p]).stdout.decode()
                    assert len(re.findall(r'DEFAULT\s+UND\s+__(?:start|stop)_ms',symbols))==2, symbols
        results.append('F713')
    (out/'report.json').write_text(json.dumps({'passed':results,'option_cases':option_evidence},indent=2)+'\n')
    print(json.dumps({'passed':results}))

if __name__=='__main__': main()
