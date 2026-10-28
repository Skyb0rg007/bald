#!/usr/bin/env python3
"""F1142/F1144--F1145, F1158--F1185: native ELF reference witnesses."""
from pathlib import Path
import shutil
import json
import os
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf
from correctness_elf_support import Elf
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()


class NativeElf(Audit):
    def setUp(self):
        super().setUp()
        (self.root/'ld').symlink_to(self.binary)
        self.refs=self.root/'refs';self.refs.mkdir()
        (self.refs/'ld').symlink_to(shutil.which('ld'))
        (self.refs/'ld.lld').symlink_to(reference_lld('ld.lld'))

    def linked(self, flavor, objects, flags=(), reference=False, output='out', warm=False):
        result,path=self.link(flavor,objects,flags,reference=reference,output=output,warm=warm)
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        return path

    def cc(self,name,source,flags=()):
        src=self.root/(name+'.c');src.write_text(source)
        obj=self.root/(name+'.o')
        self.checked(['gcc','-c',*flags,src,'-o',obj]);return obj

    def executable(self,flavor,objects,flags=(),reference=False,output='exe',warm=False):
        directory=self.refs if reference else self.root
        target=self.root/output
        command=['gcc','-B'+str(directory)+'/',*(['-fuse-ld=lld'] if flavor=='ld.lld' else []),*objects,*flags,'-o',target]
        if not reference:command+=['-Wl,--no-fork,--threads=1']
        if warm:command+=['-Wl,--stats,--incremental']
        result=self.tool(command,cache=warm)
        if warm:
            entry={'test':self.id(),'flavor':flavor,'status':result.returncode,'stderr':result.stderr.decode(errors='replace')}
            self.routes.append(entry)
            if os.environ.get('BALD_COMPLETION_ROUTES'):
                with open(os.environ['BALD_COMPLETION_ROUTES'],'a') as stream:stream.write(json.dumps(entry)+'\n')
        self.assertEqual(result.returncode,0,result.stderr.decode(errors='replace'))
        return target

    def test_f1142_archive_map_reasons_follow_lazy_symbol_order(self):
        main=self.obj('main','.globl _start\n_start: call f1\n')
        a=self.obj('a','.globl f1\nf1: call f2\n')
        b=self.obj('b','.globl f2,f3\nf2: ret\nf3: ret\n')
        archive=self.root/'lib.a';self.checked(['ar','rcs',archive,a,b])
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                report=self.root/'why'
                flags=['-u','f3','--why-extract='+str(report)] if flavor=='ld.lld' else ['-u','f3','-Map='+str(report)]
                self.linked(flavor,[main,archive],flags,reference)
                text=report.read_text()
                if flavor=='ld.lld':
                    rows=[line.split() for line in text.splitlines()[1:]]
                    self.assertEqual([row[-1] for row in rows],['f1','f2'],text)
                    self.assertIn('lib.a(a.o)',rows[-1][0])
                else:
                    header=text.split('Allocating common symbols')[0].split('Memory Configuration')[0]
                    self.assertIn('(f1)',header);self.assertIn('(f2)',header)
                    self.assertNotIn('--undefined (f3)',header)

        for count in [2,300]:
            names=[f'f{i}' for i in range(count)]
            refs=self.obj('rank-main'+str(count),'.globl _start\n_start: '+''.join('call '+name+'; ' for name in reversed(names))+'ret\n')
            member=self.obj('rank-member'+str(count),'.globl '+','.join(names)+'\n'+''.join(name+': ret\n' for name in names))
            ranked=self.root/('rank'+str(count)+'.a');self.checked(['ar','rcs',ranked,member])
            for forced in [[],['-u',names[0]]]:
                for flavor in ['bald','ld.lld']:
                    for reference in [True,False]:
                        report=self.root/'rank-why'
                        flags=['--why-extract='+str(report)] if flavor=='ld.lld' else ['-Map='+str(report)]
                        self.linked(flavor,[refs,ranked],[*flags,*forced],reference)
                        text=report.read_text()
                        if flavor=='ld.lld':
                            row=text.splitlines()[1].split()
                            self.assertEqual(row[-1],names[0],text)
                            self.assertEqual(row[0],str(refs),text)
                        else:self.assertIn('('+names[0]+')',text.split('SECTION')[0].split('Memory Configuration')[0])

            for reference in [True,False]:
                report=self.root/'backward-why'
                self.linked('ld.lld',[ranked,refs],['--why-extract='+str(report)],reference)
                row=report.read_text().splitlines()[1].split()
                self.assertEqual(row[-1],names[-1],row)
                self.assertEqual(row[0],str(refs),row)
                self.linked('ld.lld',[ranked,refs],['-u',names[0],'--why-extract='+str(report)],reference)
                row=report.read_text().splitlines()[1].split()
                self.assertEqual(row[-1],names[0],row)
                self.assertEqual(row[0],'<internal>',row)

    def test_f1144_shared_plt_operands_use_the_stub(self):
        library=self.obj('provider','.globl dfun\n.type dfun,@function\ndfun: mov $6,%eax; ret\n.size dfun,.-dfun\n')
        self.linked('bald',[library],['-shared','-soname','libprovider.so'],True,'libprovider.so')
        obj=self.obj('client','.globl lib\n.type lib,@function\nlib: lea ptr(%rip),%rax; movslq (%rax),%rdx; add %rdx,%rax; jmp *%rax\n.section .rodata,"a"\nptr: .long dfun@PLT\n.section .note.GNU-stack,"",@progbits\n')
        large=self.cc('large','extern int dfun(void);int lib(void){return dfun();}', ['-fPIC','-mcmodel=large'])
        main=self.cc('entry','int lib(void);int main(void){return lib();}')
        for code in [obj,large]:
            for reference in [True,False]:
                self.linked('ld.lld',[code,'libprovider.so'],['-shared','-soname','libclient.so'],reference,'libclient.so')
                exe=self.executable('ld.lld',[main,'libclient.so','libprovider.so'],['-Wl,-rpath,'+str(self.root)],reference=True)
                run=self.tool(['env','LD_LIBRARY_PATH='+str(self.root),exe]);self.assertEqual(run.returncode,6,run.stderr)

    def test_f1145_uncommon_unwind_encodings_have_documented_refusal(self):
        # The CIE's personality is an indirect GOTPCREL address.
        got='''.text
.globl _start,myper
_start: ret
myper: ret
.section .eh_frame,"a",@progbits
.Lcie:
.long .Lcie_end-.Lcie-4
.long 0
.byte 1
.asciz "zPR"
.uleb128 1
.sleb128 -8
.byte 16
.uleb128 6
.byte 0x9b
.long myper@GOTPCREL
.byte 0x1b
.balign 8
.Lcie_end:
.Lfde:
.long .Lfde_end-.Lfde-4
.long .Lfde+4-.Lcie
.long _start-.
.long 1
.uleb128 0
.balign 8
.Lfde_end:
'''
        short=got.replace('"zPR"','"zR"').replace('.uleb128 6\n.byte 0x9b\n.long myper@GOTPCREL\n.byte 0x1b','.uleb128 1\n.byte 0x12').replace('.long _start-.\n.long 1','.short _start-.\n.short 1')
        for name,source,kind in [('got',got,b'GOTPCREL'),('short',short,b'PC16')]:
            obj=self.obj(name,source)
            self.linked('bald',[obj],['--eh-frame-hdr'],True)
            for flavor in ['bald','ld.lld']:
                result,_=self.link(flavor,[obj],['--eh-frame-hdr'])
                self.assertNotEqual(result.returncode,0)
                self.assertIn(b'unsupported relocation R_X86_64_'+kind,result.stderr)

    def test_f1158_lld_rejects_writable_merge_sections(self):
        obj=self.obj('writable','.globl _start\n_start: ret\n.section .data.str,"awMS",@progbits,1\n.asciz "abc"\n')
        for reference in [True,False]:
            result,_=self.link('ld.lld',[obj],reference=reference)
            self.assertNotEqual(result.returncode,0);self.assertIn(b'writable SHF_MERGE',result.stderr)
        self.linked('bald',[obj])

    def test_f1159_gnu_marker_retains_link_order_metadata_and_parent(self):
        obj=self.obj('metadata','''.section .text.live,"ax",@progbits
.globl live
live: mov $1,%eax; ret
.section .text.dead,"ax",@progbits
.globl dead
dead: mov $2,%eax; ret
.section mymeta,"awo",@progbits,.text.live
.quad live
.section mymeta,"awo",@progbits,.text.dead,unique,1
.quad dead
.section .note.GNU-stack,"",@progbits
''')
        main=self.cc('main','extern void *__start_mymeta[],*__stop_mymeta[];int live(void);int main(void){return (__stop_mymeta-__start_mymeta)*10+live();}')
        for flavor,count in [('bald',2),('ld.lld',1)]:
            for reference in [True,False]:
                output=self.executable(flavor,[main,obj],['-Wl,--gc-sections'],reference)
                self.assertEqual(self.tool([output]).returncode,count*10+1)
                self.assertEqual('dead' in Elf(output).symbols(),count==2)

    def test_f1161_gnu_ifunc_aliases_have_one_canonical_address(self):
        definition=self.cc('ifunc','static int f(int x){return x+100;}static void*r(void){return f;}int fi(int) __attribute__((ifunc("r")));extern int fa(int) __attribute__((alias("fi")));',['-O2','-fPIE'])
        main=self.cc('main','int fi(int);int fa(int);int(*p)(int)=fi;int main(void){return !(&fi==&fa&&p==&fa&&p(2)==102);}',['-fPIE'])
        for reference in [True,False]:
            for flags in [['-no-pie'],['-static']]:
                output=self.executable('bald',[definition,main],flags,reference)
                self.assertEqual(self.tool([output]).returncode,0)
                symbols=Elf(output).symbols();self.assertEqual(symbols['fi'][0],symbols['fa'][0])
            self.linked('bald',[definition],['-r'],reference,'partial.o')

    def test_f1162_debug_import_values_follow_target_and_output_kind(self):
        for target,emulation,word in [('x86_64-linux-gnu','elf_x86_64','.quad'),('i386-linux-gnu','elf_i386','.long')]:
            library=self.obj('provider'+emulation,'.globl dfun\n.type dfun,@function\ndfun: ret\n',target)
            dso=self.linked('bald',[library],['-m',emulation,'-shared'],True,'lib'+emulation+'.so')
            obj=self.obj('debug'+emulation,'.globl _start\n_start: call dfun@PLT; ret\n.section .debug_info,"",@progbits\n'+word+' dfun\n'+word+' dfun+8\n',target)
            for flags in [[],['-pie'],['-shared']]:
                values=[]
                for reference in [True,False]:
                    p=self.linked('bald',[obj,dso],['-m',emulation,*flags],reference)
                    image=Elf(p);data=image.section_bytes(image.sections['.debug_info']);fmt='<2Q' if word=='.quad' else '<2I';numbers=struct.unpack(fmt,data)
                    symbols=image.symbols();plt=image.sections['.plt'][3]+16
                    values.append((numbers[0]==0,numbers[0]==plt,numbers[1]-numbers[0]))
                self.assertEqual(values[0],values[1],(emulation,flags,values))

    def test_f1163_relr_follows_both_rela_tables_before_ifunc_runtime(self):
        obj=self.cc('ifunc','''#include <sys/auxv.h>
static int g(void){return 1;}static int f(void){return 2;}static void*r(void){return getauxval(AT_HWCAP)?f:g;}int fun(void)__attribute__((ifunc("r")));int(*p)(void)=fun;int main(void){return fun()==p()?0:1;}''',['-fPIE','-O1'])
        for reference in [True,False]:
            output=self.executable('bald',[obj],['-pie','-Wl,-z,pack-relative-relocs'],reference)
            self.assertEqual(self.tool([output]).returncode,0)
            image=Elf(output);secs=image.sections
            self.assertLess(secs['.rela.dyn'][4],secs['.rela.plt'][4]);self.assertLess(secs['.rela.plt'][4],secs['.relr.dyn'][4])

    def test_f1164_canonical_function_size_is_zero(self):
        library=self.obj('provider','.globl dfun\n.type dfun,@function\ndfun: ret\n.size dfun,1\n.data\n.globl ddat\n.type ddat,@object\nddat: .quad 7\n.size ddat,8\n')
        dso=self.linked('bald',[library],['-shared'],True,'libprovider.so')
        obj=self.obj('sizes','.globl _start\n_start: ret\n.section .rodata,"a"\n.quad dfun@SIZE,ddat@SIZE\n')
        for flags in [[],['-pie']]:
            for reference in [True,False]:
                image=Elf(self.linked('ld.lld',[obj,dso],flags,reference))
                self.assertEqual(struct.unpack('<2Q',image.section_bytes(image.sections['.rodata'])),(0,8))

    def test_f1175_unprioritized_constructor_name_sort(self):
        obj=self.cc('ctors','''static int order;static void a(void){order=order*10+1;}static void b(void){order=order*10+2;}static void c(void){order=order*10+3;}__attribute__((section(".init_array"),used)) static void(*pa)(void)=a;__attribute__((section(".ctors"),used)) static void(*pb)(void)=b;__attribute__((constructor(101)))static void early(void){c();}int main(void){return order==321?0:1;}''')
        for reference in [True,False]:
            output=self.executable('bald',[obj],['-Wl,--sort-section=name'],reference)
            self.assertEqual(self.tool([output]).returncode,0)

    def test_f1176_preinit_suffix_is_not_executed(self):
        obj=self.cc('preinit','''static int order;static void a(void){order=1;}static void b(void){order=9;}__attribute__((section(".preinit_array"),used)) static void(*pa)(void)=a;__attribute__((section(".preinit_array.5"),used)) static void(*pb)(void)=b;int main(void){return order==1?0:1;}''')
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                output=self.executable(flavor,[obj],reference=reference)
                self.assertEqual(self.tool([output]).returncode,0)
                self.assertIn('.preinit_array.5',Elf(output).sections)

    def test_f1177_lld_rejects_merge_link_order_target(self):
        obj=self.obj('link-order','.section .rodata.str1.1,"aMS",@progbits,1\nq: .asciz "q"\n.section meta,"ao",@progbits,.rodata.str1.1\n.quad q\n.text\n.globl _start\n_start: ret\n')
        for reference in [True,False]:
            result,_=self.link('ld.lld',[obj],reference=reference)
            self.assertNotEqual(result.returncode,0);self.assertIn(b'non-regular section',result.stderr)
        self.linked('bald',[obj])

    def test_f1179_archive_constructors_follow_extraction_order(self):
        main=self.cc('main','extern int b;int main(void){return b==21?0:1;}')
        a=self.cc('a','extern int b;int a;__attribute__((constructor))static void c(void){b=b*10+1;}')
        b=self.cc('b','extern int a;int b;void*p=&a;__attribute__((constructor))static void c(void){b=b*10+2;}')
        archive=self.root/'lib.a';self.checked(['ar','rcs',archive,a,b])
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                output=self.executable(flavor,[main,archive],reference=reference)
                self.assertEqual(self.tool([output]).returncode,0)
            expected=None
            for warm in [False,True,True]:
                output=self.executable(flavor,[main,archive],['-Wl,--incremental'],warm=warm)
                self.assertEqual(self.tool([output]).returncode,0)
                if expected is None:expected=output.read_bytes()
                self.assertEqual(output.read_bytes(),expected)
        loose=self.cc('loose','extern int b;__attribute__((constructor))static void c(void){b=b*10+3;}')
        later=self.cc('later','extern int b;int main(void){return b==321?0:1;}')
        for reference in [True,False]:
            output=self.executable('ld.lld',[archive,loose,later],reference=reference)
            self.assertEqual(self.tool([output]).returncode,0)
        expected=None
        for warm in [False,True,True]:
            output=self.executable('ld.lld',[archive,loose,later],['-Wl,--incremental'],warm=warm)
            self.assertEqual(self.tool([output]).returncode,0)
            if expected is None:expected=output.read_bytes()
            self.assertEqual(output.read_bytes(),expected)

        c=self.cc('c','extern int b;int c;__attribute__((constructor))static void init(void){b=b*10+3;}')
        branch=self.root/'branch.a';self.checked(['ar','rcs',branch,a,b,c])
        for flavor,value in [('bald',231),('ld.lld',213)]:
            entry=self.obj('branch-main','.globl main,b,c\nmain: mov b(%rip),%eax; sub $'+str(value)+',%eax; ret\n.data\n.quad c\n.section .note.GNU-stack,"",@progbits\n')
            for reference in [True,False]:
                output=self.executable(flavor,[entry,branch],reference=reference)
                self.assertEqual(self.tool([output]).returncode,0)

        first=self.cc('independent-b','extern int state;int bi(void){return 0;}__attribute__((constructor))static void init(void){state=state*10+2;}')
        second=self.cc('independent-c','extern int state;int ci(void){return 0;}__attribute__((constructor))static void init(void){state=state*10+3;}')
        main_reverse=self.cc('independent-main','int state;int bi(void),ci(void);int main(void){ci();bi();return state==23?0:1;}')
        independent=self.root/'independent.a';self.checked(['ar','rcs',independent,first,second])
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                output=self.executable(flavor,[main_reverse,independent],reference=reference)
                self.assertEqual(self.tool([output]).returncode,0)

    def test_f1180_lld_lazy_version_names_are_defined_for_reassignment(self):
        obj=self.obj('main','.data\n.globl a\na: .long 1\n')
        lazy=self.obj('lazy','.data\n.globl lazy\nlazy: .long 2\n')
        versioned=self.obj('versioned','.data\n.globl x_impl\nx_impl: .long 3\n.symver x_impl,x@@@V1\n')
        for member,script in [(lazy,'V1 {global:a;}; V2 {global:lazy;}; V3 {global:lazy;local:*;};'),(versioned,'V1 {}; V2 {global:x;};')]:
            archive=self.root/'lib.a';archive.unlink(missing_ok=True);self.checked(['ar','rcs',archive,member])
            version=self.root/'version';version.write_text(script)
            for reference in [True,False]:
                self.linked('ld.lld',[obj,archive],['-shared','--version-script='+str(version)],reference)

    def test_f1181_gnu_split_stack_final_and_partial_links(self):
        obj=self.cc('split','__attribute__((noinline))int rec(int n){volatile char b[256];b[0]=n;return n?rec(n-1)+1:b[0];}int main(void){return rec(1000)==1000?0:1;}',['-fsplit-stack','-O1'])
        for reference in [True,False]:
            output=self.executable('bald',[obj],['-fsplit-stack'],reference)
            self.assertEqual(self.tool([output]).returncode,0)
            for flavor in (['bald'] if reference else ['bald','ld.lld']):
                partial=self.linked(flavor,[obj],['-r'],reference,'partial.o')
                self.assertIn('.note.GNU-split-stack',Elf(partial).sections)

    def test_f1183_aarch64_ifunc_pac_stubs_authenticate(self):
        obj=self.obj('ifunc','.text\n.globl _start,fi,fa\n.type fi,%gnu_indirect_function\nfi: ret\n.set fa,fi\n_start: bl fi; bl fa; ret\n.data\n.quad fi,fa\n','aarch64-linux-gnu')
        for flavor in ['bald','ld.lld']:
            for flags in [['-z','pac-plt'],['-z','pac-plt','-z','force-bti']]:
                image=Elf(self.linked(flavor,[obj],flags))
                code=image.section_bytes(image.sections['.iplt'])
                words=struct.unpack('<'+'I'*(len(code)//4),code)
                self.assertIn(0xd503219f,words);self.assertEqual(len(code)%24,0)
                if flavor=='bald':self.assertEqual(len(code),24)

    def test_f1185_lld_weak_winner_follows_load_order(self):
        member=self.cc('member','int s3=3;__attribute__((weak))int s2=2002;')
        loose=self.cc('loose','__attribute__((weak))int s2=5002;')
        main=self.cc('main','extern int s2,s3;int main(void){return s2==5002&&s3==3?0:1;}')
        archive=self.root/'lib.a';self.checked(['ar','rcs',archive,member])
        for reference in [True,False]:
            output=self.executable('ld.lld',[archive,loose,main],reference=reference)
            self.assertEqual(self.tool([output]).returncode,0)


if __name__=='__main__': unittest.main()
