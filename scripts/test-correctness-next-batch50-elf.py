#!/usr/bin/env python3
"""F1186--F1237 scoped ELF symbol, GC, archive and RISC-V witnesses."""
from pathlib import Path
import os
import json
import shutil
import struct
import sys
import unittest
from correctness_completion_support import Audit
from correctness_elf_support import Elf
from correctness_f1145 import relocations
from reference_lld import reference_lld

Audit.binary = Path(sys.argv.pop(1)).resolve()
REFERENCE_ONLY = '--reference-only' in sys.argv
if REFERENCE_ONLY:sys.argv.remove('--reference-only')


class ElfSymbols(Audit):
    def setUp(self):
        super().setUp()
        (self.root/'ld').symlink_to(self.binary)
        self.refs = self.root/'refs';self.refs.mkdir()
        (self.refs/'ld').symlink_to(shutil.which('ld'))
        (self.refs/'ld.lld').symlink_to(reference_lld('ld.lld'))
        for directory, binary in [(self.root,self.binary),(self.refs,Path('/usr/bin/riscv64-linux-gnu-ld'))]:
            (directory/'riscv64-linux-gnu-ld').symlink_to(binary)

    def arms(self):
        return [True] if REFERENCE_ONLY else [True,False]

    def cc(self, name, text, flags=(), cross=False):
        source=self.root/(name+'.c');source.write_text(text)
        output=source.with_suffix('.o')
        self.checked(['riscv64-linux-gnu-gcc' if cross else 'gcc','-c',*flags,source,'-o',output])
        return output

    def exe(self, objects, flags=(), reference=False, flavor='bald', output='program', cross=False, warm=False, success=True, threads=1):
        compiler='riscv64-linux-gnu-gcc' if cross else 'gcc'
        directory=self.refs if reference else self.root
        command=[compiler,*([] if reference and cross else ['-B'+str(directory)+'/']),*(['-fuse-ld=lld'] if flavor=='ld.lld' else []),*objects,*flags,'-o',self.root/output]
        if not reference:command+=['-Wl,--no-fork,--threads='+str(threads)]
        if warm:command+=['-Wl,--stats,--incremental']
        result=self.tool(command,cache=warm)
        if warm and os.environ.get('BALD_COMPLETION_ROUTES'):
            with open(os.environ['BALD_COMPLETION_ROUTES'],'a') as stream:
                stream.write(json.dumps({'test':self.id(),'status':result.returncode,'stderr':result.stderr.decode(errors='replace'),'command':list(map(str,command))})+'\n')
        if success:self.assertEqual(result.returncode,0,result.stderr.decode())
        else:self.assertNotEqual(result.returncode,0,result.stderr.decode())
        return self.root/output,result

    def retained_exe(self, objects, flags, edit, *, cross=False, warning=None):
        _,first=self.exe(objects,flags,warm=True,cross=cross)
        if warning:self.assertIn(warning,first.stderr.decode())
        edit()
        path,changed=self.exe(objects,flags,warm=True,cross=cross)
        if warning:self.assertIn(warning,changed.stderr.decode())
        expected=path.read_bytes()
        fresh,_=self.exe(objects,[*flags,'-Wl,--incremental'],output='fresh/program',cross=cross)
        self.assertEqual(expected,fresh.read_bytes())
        path,result=self.exe(objects,flags,warm=True,cross=cross)
        self.assertEqual(expected,path.read_bytes())
        self.assertIn('bald: null-link:',result.stderr.decode())
        if warning:self.assertIn(warning,result.stderr.decode())
        return path

    def provider(self,name,text,cross=False):
        obj=self.cc(name,text,['-fPIC'],cross)
        path,_=self.exe([obj],['-shared','-Wl,-soname,lib'+name+'.so'],reference=True,output='lib'+name+'.so',cross=cross)
        return path

    def archive(self,name,*objects):
        path=self.root/(name+'.a');self.checked(['ar','rcs',path,*objects]);return path

    def run_image(self,path,cross=False,preload=None):
        command=['env','LD_LIBRARY_PATH='+str(self.root)]
        if preload:command+=['LD_PRELOAD='+str(preload)]
        if cross:command+=['qemu-riscv64-static','-L','/usr/riscv64-linux-gnu']
        return self.tool([*command,path])

    def needed(self,path):
        elf=Elf(path);header=elf.sections['.dynamic'];strings=elf.section_bytes(elf.sections['.dynstr'])
        return [elf.string(strings,value) for tag,value in struct.iter_unpack('<qQ',elf.section_bytes(header)) if tag==1]

    def test_f1186_explicit_version_must_match_script_assignment(self):
        obj=self.cc('version','int q_impl=4;\n__asm__(".symver q_impl,q@@V1");\n',['-fPIC'])
        for target,success in [('V1',True),('V2',False)]:
            script=self.root/'version.map';script.write_text('V1 { global:q; local:*; }; V2 {};\n' if target=='V1' else 'V1 {}; V2 { global:q; local:*; };\n')
            for reference in self.arms():
                path,result=self.exe([obj],['-shared','-Wl,--version-script='+str(script),'-Wl,--no-undefined-version'],reference,success=success)
                if success:self.assertIn('q',Elf(path).symbols(dynamic=True))
                else:self.assertIn('version',result.stderr.decode())

    def test_f1187_gnu_exported_markers_bind_locally(self):
        for flavor,expected in [('bald',b'1 2\n'),('ld.lld',b'5 5\n')]:
            for reference in self.arms():
                libraries=[]
                for count in [1,2]:
                    obj=self.cc('lib'+str(count),f'__attribute__((section("mysec"),used)) static int it[{count}]={{{count}}}; extern int __start_mysec[],__stop_mysec[]; int count{count}(void){{return __stop_mysec-__start_mysec;}}',['-fPIC'])
                    library,_=self.exe([obj],['-shared','-Wl,-z,start-stop-visibility=default'],reference,flavor,output='lib'+str(count)+'.so')
                    if flavor=='bald':
                        self.assertFalse(any(name.startswith('__start_') or name.startswith('__stop_') for _,_,name,_ in relocations(Elf(library))))
                        self.assertEqual(Elf(library).symbols(dynamic=True)['__start_mysec'][5]&3,0)
                    libraries.append(library)
                main=self.cc('markers-main','#include <stdio.h>\nint count1(void),count2(void); __attribute__((section("mysec"),used)) static int mine[5]; int main(){printf("%d %d\\n",count1(),count2());}')
                path,_=self.exe([main,*libraries],['-Wl,-rpath,'+str(self.root)],reference,flavor)
                run=self.run_image(path);self.assertEqual(run.returncode,0,run.stderr);self.assertEqual(run.stdout,expected)
            if not REFERENCE_ONLY:
                def edit():
                    self.cc('markers-main','#include <stdio.h>\nint count1(void),count2(void);__attribute__((section("mysec"),used)) static int mine[6];int main(){printf("%d %d\\n",count1(),count2());}')
                # Keep frontend spelling stable while comparing changed-input output.
                flags=['-Wl,-rpath,'+str(self.root)]
                if flavor=='ld.lld':flags+=['-fuse-ld=lld']
                path=self.retained_exe([main,*libraries],flags,edit)
                self.assertEqual(self.run_image(path).stdout,b'1 2\n' if flavor=='bald' else b'6 6\n')

    def test_f1188_dropped_defsym_provider_is_not_zero(self):
        lib=self.provider('alias','int foo(void){return 42;}')
        main=self.obj('alias-main','.globl _start\n_start:call alias\n')
        for flags in [['--as-needed'],['--no-as-needed'],['--as-needed','-u','foo']]:
            for reference in self.arms():
                result,_=self.link('bald',[main,lib],['-pie',*flags,'--defsym=alias=foo'],reference=reference)
                self.assertNotEqual(result.returncode,0)
                self.assertTrue(any(word in result.stderr.decode() for word in ['undefined','no link-time address','unresolvable']),result.stderr)

    def test_f1193_gnu_weak_marker_gc_edges(self):
        item=self.cc('set','__attribute__((used,section("g_set"))) static const long value=51;',['-fdata-sections'])
        main=self.cc('weak-set','extern const long __start_g_set[] __attribute__((weak)),__stop_g_set[] __attribute__((weak)); int main(){return __start_g_set&&__stop_g_set-__start_g_set==1&&__start_g_set[0]==51?42:12;}',['-O1','-fdata-sections'])
        for flavor,expected in [('bald',42),('ld.lld',12)]:
            for pie in ['-pie','-no-pie']:
                for reference in self.arms():
                    path,_=self.exe([main,item],[pie,'-Wl,--gc-sections,-z,start-stop-gc'],reference,flavor)
                    self.assertEqual(self.run_image(path).returncode,expected)

    def test_f1194_archive_common_displaced_before_upgrade(self):
        common=self.cc('common','int s2;',['-fcommon'])
        upgrade=self.cc('upgrade','#include <stdio.h>\nint s2=1002; __attribute__((constructor)) static void c(){puts("upgrade");}')
        first=self.archive('common',common);last=self.archive('upgrade',upgrade)
        lib=self.provider('initialized','int s2=90002;')
        main=self.cc('common-main','#include <stdio.h>\nextern int s2;int main(){printf("%d\\n",s2);}')
        for needed in ['--no-as-needed','--as-needed']:
            for reference in self.arms():
                path,_=self.exe([main,first,'-Wl,'+needed,lib,last],['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
                self.assertEqual(self.run_image(path).stdout,b'90002\n')
        if not REFERENCE_ONLY:
            def edit():
                self.cc('common','int s2; int revised_common;', ['-fcommon'])
                self.archive('common',common)
            path=self.retained_exe([main,first,'-Wl,--no-as-needed',lib,last],['-no-pie','-Wl,-rpath,'+str(self.root)],edit)
            self.assertEqual(self.run_image(path).stdout,b'90002\n')

        for kind,source in [('weak','__attribute__((weak)) int s2=90002;'),('bss','int s2[4];')]:
            alternative=self.provider('negative-'+kind,source)
            for needed in ['--no-as-needed','--as-needed']:
                for reference in self.arms():
                    path,_=self.exe([main,first,'-Wl,'+needed,alternative,last],['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
                    self.assertEqual(self.run_image(path).stdout,b'upgrade\n1002\n')

        for visibility in ['hidden','protected','internal']:
            local=self.cc('local-common',f'__attribute__((visibility("{visibility}"))) int s2;',['-fcommon'])
            for reference,needed in [(ref,flag) for ref in self.arms() for flag in ['--no-as-needed','--as-needed']]:
                path,_=self.exe([main,self.archive('local-common',local),'-Wl,'+needed,lib,last],
                    ['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
                self.assertEqual(self.run_image(path).stdout,b'upgrade\n1002\n')
            local_main=self.cc('local-main','#include <stdio.h>\n'+f'extern int s2 __attribute__((visibility("{visibility}")));'+
                'int main(){printf("%d\\n",s2);}')
            self.cc('common','int s2;',['-fcommon']);self.archive('common',common)
            for reference,needed in [(ref,flag) for ref in self.arms() for flag in ['--no-as-needed','--as-needed']]:
                path,_=self.exe([local_main,first,'-Wl,'+needed,lib,last],
                    ['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
                self.assertEqual(self.run_image(path).stdout,b'upgrade\n1002\n')
        for excluded,expected in [('common.a',b'upgrade\n1002\n'),('ALL',b'upgrade\n1002\n'),('upgrade.a',b'90002\n')]:
            for reference,needed in [(ref,flag) for ref in self.arms() for flag in ['--no-as-needed','--as-needed']]:
                path,_=self.exe([main,first,'-Wl,'+needed,lib,last],
                    ['-no-pie','-Wl,--exclude-libs='+excluded,'-Wl,-rpath,'+str(self.root)],reference)
                self.assertEqual(self.run_image(path).stdout,expected)

        if not REFERENCE_ONLY:
            self.cc('common','int s2;',['-fcommon']);self.archive('common',common)
            objects=[main,first,'-Wl,--no-as-needed',lib,last]
            flags=['-no-pie','-Wl,-rpath,'+str(self.root)]
            def make_local():
                self.cc('common','__attribute__((visibility("hidden"))) int s2;',['-fcommon'])
                self.archive('common',common)
            path=self.retained_exe(objects,flags,make_local)
            self.assertEqual(self.run_image(path).stdout,b'upgrade\n1002\n')
            def make_global():
                self.cc('common','int s2;',['-fcommon']);self.archive('common',common)
            path=self.retained_exe(objects,flags,make_global)
            self.assertEqual(self.run_image(path).stdout,b'90002\n')

    def test_f1195_dso_strong_reference_promotes_regular_weak(self):
        lib=self.provider('strong','extern int v;int get(void){return v;}')
        main=self.cc('weak-main','extern int v __attribute__((weak));int get(void);int main(){return &v?get():0;}',['-fno-pie'])
        for policy in ['--allow-shlib-undefined','--unresolved-symbols=ignore-in-shared-libs']:
            for reference in self.arms():
                _,result=self.exe([main,lib],['-no-pie','-Wl,'+policy],reference,success=False)
                self.assertIn('v',result.stderr.decode())
        for policy in ['--noinhibit-exec','--warn-unresolved-symbols','--ignore-unresolved-symbol=v','--unresolved-symbols=ignore-all']:
            for reference in self.arms():
                path,result=self.exe([main,lib],['-no-pie','-Wl,--allow-shlib-undefined','-Wl,'+policy],reference)
                self.assertTrue(path.exists())
                if policy in ['--noinhibit-exec','--warn-unresolved-symbols']:
                    self.assertIn('undefined',result.stderr.decode());self.assertIn('v',result.stderr.decode())
        for reference in self.arms():
            self.exe([main,lib],['-no-pie','-Wl,--allow-shlib-undefined,--ignore-unresolved-symbol=other'],reference,success=False)
        collected=self.obj('collected-weak','.text\n.globl _start\n_start:call get@PLT;mov $60,%eax;xor %edi,%edi;syscall\n.section .text.collected,"ax",@progbits\n.globl collected\ncollected:mov v@GOTPCREL(%rip),%rax;ret\n.weak v\n')
        for gc in [False,True]:
            for reference in self.arms():
                result,path=self.link('bald',[collected,lib],['--allow-shlib-undefined',*(['--gc-sections'] if gc else [])],reference=reference)
                self.assertEqual(result.returncode==0,gc,result.stderr.decode())
                if gc:self.assertNotIn('v',Elf(path).symbols(dynamic=True))
        for reference in self.arms():
            self.exe([main,lib],['-no-pie','-Wl,--allow-shlib-undefined'],reference,flavor='ld.lld')
        empty=self.cc('weak-unused','extern int v __attribute__((weak));int main(){return &v?1:0;}')
        for reference in self.arms():
            path,_=self.exe([empty,'-Wl,--as-needed',lib],['-Wl,--allow-shlib-undefined'],reference)
            self.assertNotIn('libstrong.so',self.needed(path));self.assertEqual(self.run_image(path).returncode,0)

    def test_f1196_common_before_reference_settles_replay(self):
        c=self.cc('loose-common','int s2;',['-fcommon'])
        earlier=self.cc('earlier','__attribute__((weak)) int s2=5002;')
        weak=self.cc('weak-member','#include <stdio.h>\n__attribute__((weak)) int s2=9002;__attribute__((constructor)) static void c(){puts("weak");}')
        strong=self.cc('strong-member','#include <stdio.h>\nint s2=1002;__attribute__((constructor)) static void c(){puts("strong");}')
        main=self.cc('replay-main','#include <stdio.h>\nextern int s2;int main(){printf("%d\\n",s2);}')
        objects=[self.archive('earlier',earlier),c,main,self.archive('weak',weak),self.archive('strong',strong)]
        for reference in self.arms():
            path,_=self.exe(objects,[],reference);self.assertEqual(self.run_image(path).stdout,b'strong\n1002\n')
        if not REFERENCE_ONLY:
            def edit():
                self.cc('strong-member','#include <stdio.h>\nint s2=1003;__attribute__((constructor)) static void c(){puts("strong");}')
                self.archive('strong',strong)
            path=self.retained_exe(objects,[],edit)
            self.assertEqual(self.run_image(path).stdout,b'strong\n1003\n')

    def test_f1204_needed_dso_stays_binding_for_later_objects(self):
        lib=self.provider('needed','int s1=90001;')
        later=self.cc('later','extern int s1;void*r[]={&s1};',['-fPIC'])
        member=self.cc('provider-member','#include <stdio.h>\nint s1=1001;__attribute__((constructor)) static void c(){puts("member");}')
        main=self.cc('needed-main','#include <stdio.h>\nextern int s1;int main(){printf("%d\\n",s1);}')
        archive=self.archive('provider',member)
        for reference in self.arms():
            path,_=self.exe([main,'-Wl,--as-needed',lib,later,archive],['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
            self.assertEqual(self.run_image(path).stdout,b'90001\n')
        if not REFERENCE_ONLY:
            path=self.retained_exe([main,'-Wl,--as-needed',lib,later,archive],['-no-pie','-Wl,-rpath,'+str(self.root)],
                lambda:self.cc('later','extern int s1;void*r[]={&s1,&s1};',['-fPIC']))
            self.assertEqual(self.run_image(path).stdout,b'90001\n')
        variants=[['-Wl,--as-needed,--start-group',lib,main,'-Wl,--end-group',archive]]
        hook=self.cc('archive-hook','extern int s1;int hook(void){return s1;}')
        caller=self.cc('archive-caller','#include <stdio.h>\nint hook(void);extern int s1;int main(){printf("%d %d\\n",hook(),s1);}')
        variants.append([caller,self.archive('hook',hook),'-Wl,--as-needed',lib,archive])
        # The DSO may become needed only after extracting an earlier archive.
        archive_caller=self.cc('archive-only-caller','#include <stdio.h>\nint hook(void);int main(){printf("%d\\n",hook());}')
        variants.append([archive_caller,self.archive('hook',hook),'-Wl,--as-needed',lib,later,archive])
        for index,objects in enumerate(variants):
            for reference in self.arms():
                path,_=self.exe(objects,['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
                self.assertEqual(self.run_image(path).stdout,b'90001 90001\n' if index==1 else b'90001\n')

        # A DSO activated on a group rescan cannot undo a current-pass extraction.
        grouped=self.provider('grouped','int s1=90001;int hook(void){return 3;}')
        hook_archive=self.archive('hook',hook)
        cases=[
            (['-Wl,--start-group',grouped,archive_caller,hook_archive,'-Wl,--end-group',later,archive],b'90001\n'),
            (['-Wl,--start-group',hook_archive,grouped,archive_caller,'-Wl,--end-group',later,archive],b'90001\n'),
            (['-Wl,--start-group',grouped,hook_archive,archive_caller,'-Wl,--end-group',later,archive],b'3\n'),
            (['-Wl,--start-group',grouped,archive_caller,'-Wl,--end-group',hook_archive,later,archive],b'3\n'),
        ]
        for objects,expected in cases:
            for reference in self.arms():
                path,_=self.exe(['-Wl,--as-needed',*objects],['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
                self.assertEqual(self.run_image(path).stdout,expected)

        prefix=self.cc('prefix','int s1=1001;')
        fallback=self.cc('fallback','int s0=1000;')
        late_reader=self.cc('late-reader','extern int s0;int read_late(void){return s0;}')
        prefix_main=self.cc('prefix-main','#include <stdio.h>\nextern int s1;int read_late(void);int main(){printf("%d %d\\n",s1,read_late());}')
        prefix_dso=self.provider('prefix-dso','int s1=90001;int s0=90000;')
        for reference in self.arms():
            path,_=self.exe([prefix_main,self.archive('prefix',prefix),'-Wl,--as-needed',prefix_dso,late_reader,self.archive('fallback',fallback)],
                ['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
            self.assertEqual(self.run_image(path).stdout,b'1001 1000\n')
            self.assertNotIn('libprefix-dso.so',self.needed(path))

        settled=self.provider('settled-group','int hook(void){return 3;}int s0=90000;')
        static_hook=self.cc('static-hook','int hook(void){return 5;}')
        settled_main=self.cc('settled-main','#include <stdio.h>\nint hook(void);int read_late(void);int main(){printf("%d %d\\n",hook(),read_late());}')
        for reference in self.arms():
            path,_=self.exe(['-Wl,--as-needed,--start-group',settled,settled_main,self.archive('static-hook',static_hook),
                '-Wl,--end-group',late_reader,self.archive('fallback',fallback)],['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
            self.assertEqual(self.run_image(path).stdout,b'5 1000\n')
            self.assertNotIn('libsettled-group.so',self.needed(path))
        # Removing an erroneously extracted member must not keep a later DSO
        # that only that member demanded.
        first_dso=self.provider('activation-first','int a=90001;')
        second_dso=self.provider('activation-second','int b=91000;')
        read_a=self.cc('read-a','extern int a;int read_a(void){return a;}')
        read_b=self.cc('read-b','extern int b;int read_b(void){return b;}')
        duplicate_a=self.cc('duplicate-a','int a=1001;extern int b;void*rp=&b;')
        provider_b=self.cc('provider-b','int b=1000;')
        cascade_main=self.cc('cascade-main','#include <stdio.h>\nextern int a;int read_a(void),read_b(void);int main(){printf("%d %d %d\\n",a,read_a(),read_b());}')
        for reference in self.arms():
            path,_=self.exe([cascade_main,'-Wl,--as-needed',first_dso,read_a,self.archive('duplicate-a',duplicate_a),second_dso,read_b,self.archive('provider-b',provider_b)],
                ['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
            self.assertEqual(self.run_image(path).stdout,b'90001 90001 1000\n')
            self.assertIn('libactivation-first.so',self.needed(path));self.assertNotIn('libactivation-second.so',self.needed(path))

    def test_f1205_dropped_early_dso_does_not_bind_member_common(self):
        early=self.provider('early','int s0=91000;');late=self.provider('late','int s0=90000;')
        member=self.cc('member-common','int s1=1001;int s0;',['-fcommon'])
        main=self.cc('dropped-main','#include <stdio.h>\nextern int s0 __attribute__((weak));extern int s1;int main(){printf("%d %d\\n",&s0?s0:-1,s1);}')
        archive=self.archive('member-common',member)
        for reference in self.arms():
            path,_=self.exe(['-Wl,--as-needed',early,main,archive,late],['-no-pie','-Wl,-rpath,'+str(self.root)],reference)
            self.assertEqual(self.run_image(path).stdout,b'90000 1001\n')
            self.assertNotIn('libearly.so',self.needed(path));self.assertIn('liblate.so',self.needed(path))

    def test_f1206_implicit_dynamic_data_exports_are_not_gnu_gc_roots(self):
        obj=self.cc('dynamic-data','int plain_d=5;__attribute__((visibility("protected"))) int prot_d=6;__attribute__((weak)) int weak_d=7;int main(){return 0;}',['-fPIE','-fdata-sections'])
        script=self.root/'dynamic.list';script.write_text('{ plain_d; };\n')
        for explicit in [False,True]:
            flags=['-pie','-Wl,--dynamic-list-data,--gc-sections']+(['-Wl,--dynamic-list='+str(script)] if explicit else [])
            for reference in self.arms():
                path,_=self.exe([obj],flags,reference)
                names=Elf(path).symbols(dynamic=True)
                self.assertEqual({n for n in names if n.endswith('_d')},{'plain_d'} if explicit else set())
            if not REFERENCE_ONLY:
                path=self.retained_exe([obj],flags,lambda:self.cc('dynamic-data',
                    'int plain_d='+str(11 if explicit else 9)+';__attribute__((visibility("protected"))) int prot_d=6;__attribute__((weak)) int weak_d=7;int main(){return 0;}',
                    ['-fPIE','-fdata-sections']))
                names=Elf(path).symbols(dynamic=True)
                self.assertEqual({n for n in names if n.endswith('_d')},{'plain_d'} if explicit else set())

    def test_f1210_riscv_ignored_strong_undefineds_are_loader_imports(self):
        provider=self.provider('preload','int missing_data=7;int missing_fn(void){return 8;}',True)
        main=self.cc('ignored','#include <stdio.h>\nextern int missing_data;int missing_fn(void);int main(){printf("%d %d\\n",missing_data,missing_fn());return 0;}',['-fPIE'],True)
        for policy in ['--unresolved-symbols=ignore-all','--unresolved-symbols=ignore-in-object-files','--warn-unresolved-symbols']:
            for reference in self.arms():
                path,_=self.exe([main],['-pie','-Wl,'+policy],reference,cross=True)
                names=Elf(path).symbols(dynamic=True)
                self.assertIn('missing_data',names);self.assertIn('missing_fn',names)
                self.assertEqual(names['missing_data'][4],0);self.assertEqual(names['missing_fn'][4],0)
                run=self.run_image(path,True,provider);self.assertEqual(run.returncode,0,run.stderr);self.assertEqual(run.stdout,b'7 8\n')

    def test_f1211_group_rescan_weak_to_strong_transition(self):
        m4=self.cc('m4','extern int s3;int s1(void){return 1;}void*r4=&s3;')
        m2=self.cc('m2','int s0(void){return 0;}')
        m3=self.cc('m3','__attribute__((weak)) int s3=3;int s0(void);void*r3=(void*)&s0;')
        m1=self.cc('m1','int s1(void);void*r1=(void*)&s1;')
        main=self.cc('group-main','#include <stdio.h>\nint s1(void);int s0(void) __attribute__((weak));extern int s3 __attribute__((weak));int main(){printf("%d %d %d\\n",s1(),s0?s0():-1,&s3?s3:-1);}')
        objects=['-Wl,--start-group',self.archive('zero',m4,m2),self.archive('three',m3),main,m1,'-Wl,--end-group']
        for threads in [1,2,8]:
            for reference in self.arms():
                path,_=self.exe(objects,[],reference,threads=threads);self.assertEqual(self.run_image(path).stdout,b'1 0 3\n')

    def test_f1222_riscv_protected_data_and_function_addresses(self):
        data=self.provider('protected','__attribute__((visibility("protected"))) int pv[4]={7};int*lib_pv(void){return pv;}',True)
        main=self.cc('protected-main','#include <stdio.h>\nextern int pv[];int*lib_pv(void);int main(){pv[0]=9;printf("%d %d\\n",pv[0],lib_pv()[0]);return 0;}',['-fno-pie'],True)
        for reference in self.arms():
            path,result=self.exe([main,data],['-no-pie','-Wl,-rpath,'+str(self.root)],reference,cross=True)
            self.assertIn('dangerous',result.stderr.decode())
            self.assertTrue(any(kind==4 and name=='pv' for _,kind,name,_ in relocations(Elf(path))))
            run=self.run_image(path,True);self.assertEqual(run.returncode,0,run.stderr);self.assertEqual(run.stdout,b'9 7\n')
        if not REFERENCE_ONLY:
            path=self.retained_exe([main,data],['-no-pie','-Wl,-rpath,'+str(self.root)],
                lambda:self.cc('protected-main','#include <stdio.h>\nextern int pv[];int*lib_pv(void);int main(){pv[0]=10;printf("%d %d\\n",pv[0],lib_pv()[0]);return 0;}', ['-fno-pie'],True),
                cross=True,warning='dangerous')
            self.assertEqual(self.run_image(path,True).stdout,b'10 7\n')
        function=self.provider('protected-function','__attribute__((visibility("protected"))) int pf(void){return 5;}void*lib_pf(void){return(void*)pf;}',True)
        main=self.cc('protected-function-main','#include <stdio.h>\nint pf(void);void*lib_pf(void);int main(){int(*f)(void)=pf;printf("%d %d\\n",f(),(void*)f==lib_pf());return 0;}',['-fno-pie'],True)
        for reference in self.arms():
            path,_=self.exe([main,function],['-no-pie','-Wl,-rpath,'+str(self.root)],reference,cross=True)
            run=self.run_image(path,True);self.assertEqual(run.returncode,0,run.stderr);self.assertEqual(run.stdout,b'5 0\n')

    def test_f1229_script_markers_do_not_gain_lld_gc_edges(self):
        obj=self.obj('provide','.section scnfoo,"aw",@progbits\n.quad 7\n.text\n.globl _start\n_start:mov __start_scnfoo(%rip),%rax;ret\n')
        script=self.root/'provide.ld';script.write_text('ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text) } PROVIDE(__start_scnfoo = .); scnfoo : { *(scnfoo) } PROVIDE(__stop_scnfoo = .);}\n')
        for flavor,kept in [('bald',True),('ld.lld',False)]:
            for reference in self.arms():
                result,path=self.link(flavor,[obj],['--gc-sections','-T',script],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode());self.assertEqual('scnfoo'in Elf(path).sections,kept)

    def test_f1236_partial_collected_markers_remain_global_undefined(self):
        obj=self.obj('partial-marker','.section discarded_set,"aw",@progbits\n.quad 7\n.text\n.globl _start\n_start:.long __start_discarded_set-.;ret\n')
        for flavor in ['bald','ld.lld']:
            for reference in self.arms():
                result,path=self.link(flavor,[obj],['-r','--gc-sections','-u','_start','-z','start-stop-gc'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr.decode())
                symbols=Elf(path).symbols();self.assertEqual(symbols['__start_discarded_set'][4],0);self.assertEqual(symbols['__start_discarded_set'][3],1)
                self.assertNotIn('discarded_set',Elf(path).sections)


if __name__=='__main__':
    unittest.main()
