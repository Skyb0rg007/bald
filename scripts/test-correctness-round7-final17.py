#!/usr/bin/env python3
"""Round seven F1384--F1400 retained regression cases."""
from pathlib import Path
import os
import re
import struct
import sys
import unittest
from correctness_completion_support import Audit, macho
from correctness_elf_support import Elf


class Round7(Audit):
    def script(self, text):
        path = self.root / 'layout.ld'; path.write_text(text); return path

    def linked(self, flavor, objects, flags=(), reference=False, output='out'):
        result, path = self.link(flavor, objects, flags, reference=reference, output=output)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        return Elf(path)

    def lma(self, image, name):
        h = image.sections[name]
        for kind, _, off, vma, lma, filesz, _, _ in image.segments:
            if kind == 1 and off <= h[4] and h[4] + h[5] <= off + filesz:
                return lma + h[3] - vma
        self.fail('missing LOAD for ' + name)

    def test_f1384_gnu_at_dot_is_zero(self):
        obj = self.obj('at', '.globl _start\n_start: ret\n.data\n.quad 1\n')
        for expr in ['.', '. + 0x1000', 'ALIGN(16)']:
            script = self.script('SECTIONS { . = 0x400000; .text : { *(.text) } .data : AT(' + expr + ') { *(.data) } }')
            for flavor in ['bald', 'ld.lld']:
                reference = self.linked(flavor, [obj], ['-T', script], True)
                actual = self.linked(flavor, [obj], ['-T', script])
                self.assertEqual(self.lma(actual, '.data'), self.lma(reference, '.data'))

    def test_f1385_gnu_code_inherits_unaligned_load_offset(self):
        obj = self.obj('follow', '.globl _start\n_start: ret\n.section .ro,"a"\n.zero 28\n.section .tx,"ax"\n.zero 15\n')
        for load in ['0x2001', '0x2003', '0x2400']:
            script = self.script('SECTIONS { . = 0x8008; .ro : AT(' + load + ') { *(.ro) } .tx : { *(.tx) } .text : { *(.text) } }')
            for extra in [[], ['-z', 'noseparate-code']]:
                reference = self.linked('bald', [obj], ['-T', script, *extra], True)
                actual = self.linked('bald', [obj], ['-T', script, *extra])
                for name in ['.ro', '.tx', '.text']:
                    self.assertEqual(self.lma(actual, name), self.lma(reference, name), name)
                self.assertEqual(sum(p[0] == 1 for p in actual.segments), sum(p[0] == 1 for p in reference.segments))

        writable = self.obj('writable', '.globl _start\n_start: .space 12\n.data\n.byte 1\n.section .tail,"aw"\n.byte 1\n')
        for memory in ['', 'MEMORY { R : ORIGIN = 0x1000, LENGTH = 0x10000 }']:
            region = '>R' if memory else ''
            for fixed in ['', '0x4000']:
                script = self.script(f'{memory} SECTIONS {{ .text 0x1000 : AT(0x2000) {{ *(.text) }} {region} .data {fixed} : {{ *(.data) }} {region} .tail : {{ *(.tail) }} {region} }}')
                reference = self.linked('bald', [writable], ['-T', script], True)
                actual = self.linked('bald', [writable], ['-T', script])
                for name in ['.text', '.data', '.tail']:
                    self.assertEqual(self.lma(actual, name), self.lma(reference, name), (memory, fixed, name))

    def test_f1386_gnu_explicit_address_aligns_inherited_lma(self):
        obj = self.obj('align', '.globl _start\n_start: ret\n.section .a1,"a"\n.p2align 3\n.zero 16\n.section .a2,"a"\n.zero 3\n')
        script = self.script('SECTIONS { . = 0x400000; .text : { *(.text) } .o0 : AT(0x400001) { *(.a1) } .o2 0x400100 : ALIGN(0x100) { *(.a2) } /DISCARD/ : { *(*) } }')
        reference = self.linked('bald', [obj], ['-T', script], True)
        actual = self.linked('bald', [obj], ['-T', script])
        self.assertEqual(self.lma(actual, '.o2'), self.lma(reference, '.o2'))

    def test_f1387_lld_nested_align_replaces_pending_alignment(self):
        obj = self.obj('nested', '.globl _start\n_start: ret\n')
        expressions = ['ALIGN(ALIGN(1,256),8)', 'ALIGN((ALIGN(1,256)),8)', 'ALIGN(1 ? ALIGN(1,256) : 9,8)', 'ALIGN(ABSOLUTE(ALIGN(1,256)),8)', 'ALIGN(ALIGN(1,256)+0,8)']
        script = self.script('SECTIONS { .text : { *(.text) } ' + ''.join(f'x{i} = {e};' for i,e in enumerate(expressions)) + ' }')
        for flavor in ['bald', 'ld.lld']:
            reference = self.linked(flavor, [obj], ['-T', script], True).symbols()
            actual = self.linked(flavor, [obj], ['-T', script]).symbols()
            for i in range(len(expressions)):
                self.assertEqual(actual[f'x{i}'][0], reference[f'x{i}'][0], (flavor, expressions[i]))

    def test_f1388_lld_keeps_explicit_misaligned_output_address(self):
        obj = self.obj('explicit', '.globl _start\n_start: ret\n.section .a,"a"\n.p2align 4\n.globl aa\naa: .byte 1\n')
        script = self.script('SECTIONS { . = 0x400000; .text : { *(.text) } .o5 0x400021 : ALIGN(0x100) { *(.a) } }')
        for flavor in ['bald', 'ld.lld']:
            reference = self.linked(flavor, [obj], ['-T', script], True)
            actual = self.linked(flavor, [obj], ['-T', script])
            self.assertEqual(actual.sections['.o5'][3:6:2], reference.sections['.o5'][3:6:2])
            self.assertEqual(actual.symbols()['aa'][0], reference.symbols()['aa'][0])


    def test_f1389_wasm64_pic_table32_validates(self):
        source = self.root / 'fp.c'; source.write_text('static int f(int x){return x+1;} int (*p)(int)=f; int g(void){return p(41);}')
        self.checked(['/usr/bin/clang-18', '--target=wasm64-unknown-unknown', '-O1', '-fPIC', '-c', source, '-o', 'fp.o'])
        for mode in ['-shared', '-pie']:
            result, path = self.link('wasm-ld', ['fp.o'], ['-mwasm64', mode, '--no-entry', '--experimental-pic', '--export=g'])
            self.assertEqual(result.returncode, 0, result.stderr)
            self.checked(['node', '-e', 'new WebAssembly.Module(require("fs").readFileSync(process.argv[1]))', path])
            self.assertIn(b'__table_base32', path.read_bytes())

    def test_f1390_gnu_remaps_statement_names(self):
        objects = [self.obj(n, f'.globl {n}\n{n}: ret\n') for n in ['f', 'g', 'h']]
        (self.root / 'L').mkdir(); self.checked(['ar', 'rc', 'L/libh.a', objects[2]])
        self.checked(['ar', 'rc', 'L/libg.o.a', objects[1]])
        script = self.root / 'implicit.ld'; script.write_text('INPUT(g.o)')
        variants = [([objects[0], script, '--remap-inputs=g.o=h.o'], {'f','h'}),
                    ([objects[0], '--remap-inputs=g.o=h.o', script], {'f','h'}),
                    ([objects[0], '--remap-inputs=*/libh.a=g.o', '-LL', '--whole-archive', '-lh'], {'f','h'}),
                    ([objects[0], '--remap-inputs=h=g.o', '-LL', '--whole-archive', '-lh'], {'f','g'}),
                    ([objects[0], '--remap-inputs=g.o=NUL', 'g.o', 'h.o'], {'f','h'})]
        for args, expected in variants:
            for reference in [True, False]:
                image = self.linked('bald', args, ['-shared'], reference)
                self.assertEqual(set(image.symbols()) & {'f','g','h'}, expected, (args,reference))

    def macho_flags(self):
        (self.root / 'libSystem.tbd').write_text('--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /usr/lib/libSystem.B.dylib\nexports:\n  - archs: [ arm64 ]\n    symbols: [ dyld_stub_binder, _puts ]\n...\n')
        return ['-arch','arm64','-platform_version','macos','11.0','11.0']

    def test_f1391_promoted_section_boundaries_have_no_twin(self):
        obj = self.obj('bounds', '.globl _main\n_main: adrp x0, _puts@GOTPAGE\nldr x0,[x0,_puts@GOTPAGEOFF]\nret\n.data\n.quad section$start$__DATA_CONST$__got,section$end$__DATA_CONST$__got\n', 'arm64-apple-macos11')
        extra = self.obj('promoted', '.section __DATA,__const\n.quad 7\n.section __DATA,__mod_init_func,mod_init_funcs\n.quad _init\n.text\n_init: ret\n.data\n.quad section$start$__DATA_CONST$__const,section$end$__DATA_CONST$__const\n.quad section$start$__DATA_CONST$__mod_init_func,section$end$__DATA_CONST$__mod_init_func\n', 'arm64-apple-macos11')
        flags = self.macho_flags()
        for reference in [True, False]:
            result, path = self.link('ld64.lld', [obj, extra, 'libSystem.tbd'], flags, reference=reference)
            self.assertEqual(result.returncode, 0, result.stderr)
            image = macho(path); section = image['sections'][('__DATA_CONST','__got')]; data = image['sections'][('__DATA','__data')][3]
            self.assertEqual(struct.unpack('<QQ', data[:16]), (section[0], section[0]+section[1]))
            headers = self.checked(['llvm-objdump', '--macho', '--section-headers', path])
            self.assertEqual(len(re.findall(rb'\b__got\b', headers)), 1)
            for i,name in enumerate(['__const','__mod_init_func']):
                section=image['sections'][('__DATA_CONST',name)]
                self.assertEqual(struct.unpack_from('<QQ',data,16+i*16),(section[0],section[0]+section[1]))
                self.assertEqual(len(re.findall(rb'\b'+name.encode()+rb'\b',headers)),1)


    def pe_object(self, source, name='p'):
        path = self.root / (name + '.c'); path.write_text(source)
        self.checked(['clang','--target=x86_64-pc-windows-msvc','-g','-gcodeview','-O1','-c',path,'-o',name+'.obj'])
        return self.root / (name+'.obj')

    def test_f1392_bss_pdb_contribution_crc(self):
        obj = self.pe_object('int initialized=5; int zeroed; int mainCRTStartup(void){return initialized+zeroed;}')
        for reference in [True, False]:
            result, _ = self.link('lld-link', [obj], ['/debug','/pdb:out.pdb','/nodefaultlib','/entry:mainCRTStartup','/subsystem:console'], reference=reference)
            self.assertEqual(result.returncode,0,result.stderr)
            text = self.checked(['llvm-pdbutil','dump','-section-contribs','out.pdb']).decode()
            contributions = text.split('mod =')[1:]
            bss = [c for c in contributions if 'uninit' in c.lower()]
            self.assertTrue(bss,text)
            for contribution in bss: self.assertIn('data crc = 4294967295',contribution)

    def test_f1396_documented_macho_options_reach_parser(self):
        obj = self.obj('options', '.globl _main\n_main: ret\n', 'arm64-apple-macos11')
        flags = self.macho_flags()
        for option in [['-deduplicate'],['-warn_duplicate_libraries'],['-warn_unused_dylibs'],['-no_warn_unused_dylibs'],['-tvos_simulator_version_min','14.0'],['-watchos_simulator_version_min','7.0']]:
            if 'simulator' in option[0]:
                platform = 'tvos' if 'tvos' in option[0] else 'watchos'
                obj = self.obj('sim', '.globl _main\n_main: ret\n', 'arm64-apple-'+platform+option[1]+'-simulator')
                (self.root/'libSystem.tbd').write_text('--- !tapi-tbd-v4\ntbd-version: 4\ntargets: [ arm64-'+platform+'-simulator ]\ninstall-name: /usr/lib/libSystem.B.dylib\n...\n')
                base = flags[:2]
            else:
                base = flags
            result,_ = self.link('ld64.lld',[obj,'libSystem.tbd'],[*base,*option])
            self.assertEqual(result.returncode,0,result.stderr)

    def test_f1397_reexport_preserves_tlv_kind(self):
        obj = self.obj('dylib', '.globl _anchor\n_anchor: ret\n', 'arm64-apple-macos11')
        flags = self.macho_flags()
        (self.root / 'ext.tbd').write_text('--- !tapi-tbd-v3\narchs: [ arm64 ]\nplatform: macosx\ninstall-name: /x/libext.dylib\nexports:\n  - archs: [ arm64 ]\n    thread-local-symbols: [ _ext_tlv ]\n...\n')
        client = self.obj('client', '.globl _main\n_main: adrp x0,_ext_tlv@TLVPPAGE\nldr x0,[x0,_ext_tlv@TLVPPAGEOFF]\nret\n', 'arm64-apple-macos11')
        for reference in [True,False]:
            result,path = self.link('ld64.lld',[obj,'libSystem.tbd','ext.tbd'],[*flags,'-dylib','-install_name','/x/rx.dylib','-exported_symbol','_ext_tlv'],reference=reference,output='rx.dylib')
            self.assertEqual(result.returncode,0,result.stderr)
            for consumer in [True,False]:
                result,_=self.link('ld64.lld',[client,'libSystem.tbd',path],flags,reference=consumer)
                self.assertEqual(result.returncode,0,result.stderr)

    def test_f1399_already_needed_dso_shadows_backward_archive(self):
        def cc(name,text,flags=()):
            path=self.root/(name+'.c'); path.write_text(text)
            self.checked(['clang',*flags,'-c',path,'-o',name+'.o']); return self.root/(name+'.o')
        a=cc('a','int s2(void); int a_use(void){return s2();}')
        d=cc('d','int s2(void){return 103;} int s1(void){return 101;}',['-fPIC'])
        c=cc('c','#include <stdio.h>\nint s1(void); int a_use(void); int main(){printf("%d %d\\n",s1(),a_use());}')
        e=cc('e','int s1(void){return 401;}')
        self.checked(['clang','-shared',d,'-o','libd.so']); self.checked(['ar','rc','e.a',e])
        for args in [[a,'e.a','-Wl,--as-needed','./libd.so',c],['e.a',a,'-Wl,--as-needed','./libd.so',c],[a,'e.a','-Wl,--as-needed','./libd.so','-Wl,--no-as-needed',c]]:
            for linker in ['/usr/bin/ld',str(self.root/'bald')]:
                self.checked(['clang','--ld-path='+linker,*args,'-Wl,-rpath,'+str(self.root),'-o','program'])
                self.assertEqual(self.checked([self.root/'program']),b'101 103\n')


    def test_f1393_synthetic_chunk_pdb_publics(self):
        source=self.root/'guard.c'; source.write_text('int foo(int x){return x+1;} int (*tab)(int)=foo; extern void *__guard_fids_table; void *__guard_dispatch_icall_fptr; void *__guard_check_icall_fptr; int mainCRTStartup(void){return tab(1)+(int)(unsigned long long)&__guard_fids_table;}')
        self.checked(['clang','--target=x86_64-pc-windows-msvc','-g','-gcodeview','-O1','-Xclang','-cfguard','-c',source,'-o','guard.obj'])
        for reference in [True,False]:
            result,_=self.link('lld-link',['guard.obj'],['/debug','/pdb:guard.pdb','/guard:cf','/nodefaultlib','/entry:mainCRTStartup','/subsystem:console'],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr)
            publics=self.checked(['llvm-pdbutil','dump','-publics','guard.pdb'])
            self.assertIn(b'__guard_fids_table',publics)
        obj=self.obj('mingw','.globl mainCRTStartup\nmainCRTStartup: ret\n.data\n.quad __CTOR_LIST__,__DTOR_LIST__,__RUNTIME_PSEUDO_RELOC_LIST__,__RUNTIME_PSEUDO_RELOC_LIST_END__\n','x86_64-w64-windows-gnu')
        for reference in [True,False]:
            result,_=self.link('ld.lld',[obj],['-m','i386pep','--entry=mainCRTStartup','--pdb=mingw.pdb'],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr)
            publics=self.checked(['llvm-pdbutil','dump','-publics','mingw.pdb'])
            for name in [b'__CTOR_LIST__',b'__DTOR_LIST__',b'__RUNTIME_PSEUDO_RELOC_LIST__',b'__RUNTIME_PSEUDO_RELOC_LIST_END__']: self.assertIn(name,publics)

    def test_f1394_elfv1_icf_retains_comdat_descriptor(self):
        for name,source in [('plain','extern "C" int f1(int x){return x*3+1;}'),('templ','template<class T> int tf(T x){return x*3+1;} template int tf<int>(int);')]:
            path=self.root/(name+'.cpp');path.write_text(source)
            self.checked(['clang++','--target=powerpc64-linux-gnu','-O2','-ffunction-sections','-c',path,'-o',name+'.o'])
        main=self.obj('pointers','.globl _start\n_start: blr\n.data\n.globl p1,p2\np1: .quad f1\np2: .quad _Z2tfIiEiT_\n','powerpc64-linux-gnu')
        for flavor in ['bald','ld.lld']:
            for flags in [[],['--icf=all']]:
                image=self.linked(flavor,[main,'plain.o','templ.o'],flags)
                symbols=image.symbols()
                self.assertIn('_Z2tfIiEiT_',symbols)
                pointers=[struct.unpack('>Q',image.bytes_at(symbols[p][0],8))[0] for p in ['p1','p2']]
                self.assertTrue(all(pointers),pointers)
                self.assertNotEqual(*pointers)
                if flags: self.assertEqual(*(struct.unpack('>Q',image.bytes_at(p,8))[0] for p in pointers))

    def test_f1395_gnu_pie_absolute_eh_frame_runs_exceptions(self):
        (self.root/'throw.cpp').write_text('int fail(){try{throw 7;}catch(int x){throw x;}}')
        (self.root/'main.cpp').write_text('int fail(); int main(){try{fail();}catch(int x){return x+35;} return 3;}')
        self.checked(['g++','-O1','-fno-pic','-mcmodel=large','-c','throw.cpp','-o','throw.o'])
        self.checked(['g++','-O1','-fPIE','-c','main.cpp','-o','main.o'])
        (self.root/'unused.cpp').write_text('void helper(){try{throw 8;}catch(int x){throw x+1;}}')
        self.checked(['g++','-O1','-fno-pic','-mcmodel=large','-c','unused.cpp','-o','unused.o'])
        for linker in ['/usr/bin/ld',str(self.root/'bald')]:
            for extra in [[], ['-Wl,--gc-sections'], ['-Wl,-z,pack-relative-relocs']]:
                self.checked(['clang++','--ld-path='+linker,'-pie','main.o','throw.o','unused.o',*extra,'-o','exception'])
                result=self.tool([self.root/'exception']);self.assertEqual(result.returncode,42,result.stderr)
                dynamic=self.checked(['llvm-readelf','-d','exception']);self.assertIn(b'TEXTREL',dynamic)
        obj=self.obj('absolute-eh', '.globl _start\n.type _start,@function\n_start:\n.cfi_startproc\n.cfi_personality 0,mypers\n.cfi_lsda 0,lsda\nret\n.cfi_endproc\n.globl mypers\n.type mypers,@function\nmypers: ret\n.data\nlsda: .quad 0\n')
        for reference in [True,False]:
            self.linked('bald',[obj],['-pie'],reference)

    def test_f1398_coldfire_cpu32_never_receive_68020_plt(self):
        from correctness_completion_support import elf_object
        for flags in [0,0x8065,0x00810000]:
            obj=elf_object(self.root/'m68k.o',[{'name':'.text','type':1,'flags':6,'align':2,'data':bytes.fromhex('4eb9000000004e75')}],[{'name':'ext','section':0,'type':2}],machine=4,bits=32,big=True,flags=flags,extra_sections=[{'name':'.rela.text','type':4,'align':4,'entsize':12,'link':'.symtab','info':1,'data':struct.pack('>IIi',2,1<<8|13,0)}])
            result,_=self.link('bald',[obj],['-shared'])
            if flags:
                self.assertNotEqual(result.returncode,0)
                self.assertRegex(result.stderr,rb'ColdFire|CPU32|processor variant')
            else: self.assertEqual(result.returncode,0,result.stderr)

    def test_f1400_elfv1_exported_ifunc_words_use_resolver_result(self):
        (self.root/'lib.c').write_text('int f(void); void *libaddr(void){return (void*)f;} int libcall(void){return f();}')
        (self.root/'main.c').write_text('static int fi(void){return 77;} static void *rf(void){return fi;} int f(void) __attribute__((ifunc("rf"))); int (*volatile exe_fptr)(void)=f; void *libaddr(void); int libcall(void); void _start(void){void *mine=(void*)f,*lib=libaddr(); long code=(mine==lib && (void*)exe_fptr==lib && libcall()==77)?42:3; register long r0 __asm__("r0")=1; register long r3 __asm__("r3")=code; __asm__ volatile("sc"::"r"(r0),"r"(r3):"memory"); __builtin_unreachable();}')
        for name in ['lib','main']: self.checked(['clang','--target=powerpc64-linux-gnu','-O1','-fPIC','-c',name+'.c','-o',name+'.o'])
        result,library=self.link('bald',['lib.o'],['-shared','-soname','libifunc.so'],output='libifunc.so');self.assertEqual(result.returncode,0,result.stderr)
        got = self.obj('ifunc-got','.globl got_probe\n.type got_probe,@function\ngot_probe: ld 3,f@got(2)\nblr\n','powerpc64-linux-gnu')
        for flags in [['-pie'], [], ['-pie','-z','pack-relative-relocs']]:
            image=self.linked('bald',['main.o',got,library],[*flags,'--dynamic-linker=/lib64/ld64.so.1','-rpath',str(self.root)])
            text=self.checked(['llvm-readelf','-r',self.root/'out'])
            self.assertGreaterEqual(text.count(b'R_PPC64_IRELATIVE'),3,text)
            self.assertEqual(image.symbols(True)['f'][2],10)
            if os.environ.get('BALD_QEMU_PPC64'):
                result=self.tool([os.environ['BALD_QEMU_PPC64'],'-L',os.environ['BALD_PPC64_SYSROOT'],self.root/'out']);self.assertEqual(result.returncode,42,result.stderr)



if __name__ == '__main__':
    Round7.binary = str(Path(sys.argv.pop(1)).resolve())
    unittest.main()
