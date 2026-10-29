#!/usr/bin/env python3
"""Reference-backed policies for the oldest open resolution backlog (2026-10-29)."""
from pathlib import Path
import struct
import os
import subprocess
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary = Path(sys.argv.pop(1)).resolve()


def symbols(path, table='.symtab'):
    image=elf(path); header,data=image['sections'][table]
    string_header,string_data=list(image['sections'].values())[header[6]]
    answer={}
    for offset in range(0,len(data),24):
        name,info,other,section,value,size=struct.unpack_from('<IBBHQQ',data,offset)
        label=string_data[name:].split(b'\0',1)[0].decode()
        if label:answer[label]=(info>>4,info&15,other,section,value,size)
    return answer


class Resolution(Audit):
    def shared(self,name,source):
        obj=self.obj(name,source)
        result,path=self.link('bald',[obj],['-shared'],output=name+'.so',reference=True)
        self.assertEqual(result.returncode,0,result.stderr)
        return path

    def cobj(self,name,source,flags=()):
        path=self.root/(name+'.c');path.write_text(source)
        obj=path.with_suffix('.o');self.checked(['gcc','-c',*flags,path,'-o',obj]);return obj

    def executable(self,flavor,objects,flags=(),reference=False,success=True,warm=False,output="program"):
        from reference_lld import reference_lld
        directory=self.root/('reference-'+flavor if reference else 'candidate-'+flavor)
        directory.mkdir(exist_ok=True)
        driver='ld' if flavor=='bald' else 'ld.lld'
        target=Path('/usr/bin/ld') if reference and flavor=='bald' else reference_lld('ld.lld') if reference else self.binary
        if not (directory/driver).exists():(directory/driver).symlink_to(target)
        path=self.root/output
        result=self.tool(['gcc','-B'+str(directory)+'/',*(['-fuse-ld=lld'] if flavor=='ld.lld' else []),
                          *([] if reference else ['-Wl,--no-fork,--threads=1']),*flags,*(['-Wl,--incremental,--stats'] if warm and not reference else []),*objects,'-o',path],cache=warm)
        self.assertEqual(result.returncode==0,success,result.stderr)
        self.last_executable_result=result
        return path

    def test_f1247_weak_archive_then_shared_strong_reference(self):
        use=self.cobj('use','int hook(void); int lib_call(void){return hook();}', ['-fPIC'])
        lib=self.root/'use.so';self.checked(['gcc','-shared',use,'-o',lib])
        hook=self.cobj('hook','int hook(void){return 42;}')
        main=self.cobj('main','#include <stdio.h>\nint hook(void) __attribute__((weak)); int lib_call(void); int main(){printf("%d %d\\n",hook?1:0,lib_call());}')
        archive=self.root/'hook.a';self.checked(['ar','rcs',archive,hook])
        for order,expected in [([main,archive,lib],b'1 42\n'),([archive,main,lib],b'1 42\n'),([main,lib,archive],None)]:
            for reference in [True,False]:
                path=self.executable('ld.lld',order,reference=reference);run=self.tool([path])
                if expected is None:self.assertNotEqual(run.returncode,0);self.assertIn(b'hook',run.stderr)
                else:self.assertEqual((run.returncode,run.stdout),(0,expected),run.stderr)

    def test_f1259_lld_fortran_common_accepts_function_upgrade(self):
        main=self.obj('common-function','.globl _start\n_start: ret\n.comm xa,4,4\n')
        func=self.obj('func','.text\n.globl xa\n.type xa,@function\nxa: ret\n.data\n.globl member_marker\nmember_marker:.long 9\n')
        archive=self.root/'functions.a';self.checked(['ar','rcs',archive,func])
        for flavor,flags,upgrades in [('bald',[],False),('ld.lld',[],False),('ld.lld',['--fortran-common'],True)]:
            for reference in [True,False]:
                result,path=self.link(flavor,[main,archive],flags,reference=reference,warm=not reference)
                self.assertEqual(result.returncode,0,result.stderr);table=symbols(path)
                self.assertEqual(table['xa'][1],2 if upgrades else 1)
                self.assertEqual('member_marker' in table,upgrades)
            self.compare(flavor,[main,archive],flags)

    def test_f1265_weak_and_bss_dso_preserve_common_archive_upgrades(self):
        main=self.cobj('common-main','#include <stdio.h>\nextern int xa; int main(){printf("%d\\n",xa);}')
        common=self.cobj('common','int xa;', ['-fcommon'])
        member=self.cobj('strong','#include <stdio.h>\nint xa=9; __attribute__((constructor)) static void c(void){puts("member ctor");}')
        archive=self.root/'strong.a';self.checked(['ar','rcs',archive,member])
        for name,definition in [('weak','__attribute__((weak)) int xa=7;'),('bss','int xa;'),('function','int xa(void){return 7;}')]:
            obj=self.cobj(name,definition,['-fPIC','-fno-common']);lib=self.root/(name+'.so');self.checked(['gcc','-shared',obj,'-o',lib])
            for objects in [[main,lib,common,archive],[main,common,lib,archive]]:
                for reference in [True,False]:
                    path=self.executable('bald',objects,['-Wl,--no-as-needed'],reference=reference);run=self.tool([path])
                    self.assertEqual((run.returncode,run.stdout),(0,b'member ctor\n9\n'),(name,run.stderr))
                    self.assertNotEqual(symbols(path)['xa'][3],0)
        # A strong initialized provider still binds the common and suppresses extraction.
        obj=self.cobj('initialized','int xa=7;', ['-fPIC']);lib=self.root/'initialized.so';self.checked(['gcc','-shared',obj,'-o',lib])
        for reference in [True,False]:
            path=self.executable('bald',[main,lib,common,archive],['-Wl,--no-as-needed'],reference=reference);run=self.tool([path])
            self.assertEqual((run.returncode,run.stdout),(0,b'7\n'),run.stderr)

    def test_f1260_versioned_shared_need_extracts_matching_archive_only(self):
        version=self.root/'version.map';version.write_text('V1 { global: xa; local: *; };')
        provider=self.obj('provider','.text\n.globl xa\n.type xa,@function\nxa: mov $7,%eax\n ret\n')
        result,libv=self.link('bald',[provider],['-shared','--version-script='+str(version),'-soname','libv.so'],output='libv.so',reference=True)
        self.assertEqual(result.returncode,0,result.stderr)
        use=self.obj('use-version','.text\n.globl lib_call\n.type lib_call,@function\nlib_call: sub $8,%rsp\n call xa@PLT\n add $8,%rsp\n ret\n')
        result,libu=self.link('bald',[use,libv],['-shared','-soname','libu.so','-rpath',str(self.root)],output='libu.so',reference=True)
        self.assertEqual(result.returncode,0,result.stderr)
        main=self.cobj('version-main','#include <stdio.h>\nint lib_call(void); int main(){printf("%d\\n",lib_call());}')
        for spelling in ['xa@@V1','xa@V1','xa','xa@@OTHER']:
            source='.text\n.globl impl\n.type impl,@function\nimpl: mov $77,%eax\n ret\n'+('.symver impl,'+spelling+'\n' if spelling!='xa' else '.globl xa\n.set xa,impl\n')
            member=self.obj('version-member',source);archive=self.root/'version.a';archive.unlink(missing_ok=True);self.checked(['ar','rcs',archive,member])
            for flavor in ['bald','ld.lld']:
                expected=77 if spelling=='xa@V1' or flavor=='bald' and spelling=='xa@@V1' else 7
                for reference in [True,False]:
                    path=self.executable(flavor,[main,libu,archive],['-Wl,-rpath,'+str(self.root),'-Wl,-rpath-link,'+str(self.root)],reference=reference)
                    run=self.tool([path]);self.assertEqual((run.returncode,run.stdout),(0,str(expected).encode()+b'\n'),(flavor,spelling,run.stderr))

    def test_f1246_gnu_dso_definition_types_obey_read_time_compatibility(self):
        main=self.cobj('type-main','#include <stdio.h>\nint value(void),lib_call(void); int main(){printf("%d %d\\n",value(),lib_call());}')
        own_sources={
            'object':'int status=5; int value(void){return status;}',
            'weak':'__attribute__((weak)) int status=5; int value(void){return status;}',
            'function':'int status(void){return 5;} int value(void){return status();}',
            'ifunc':'static int i(void){return 5;} static void*r(void){return i;} int status(void)__attribute__((ifunc("r"))); int value(void){return status();}',
            'tls':'__thread int status=5; int value(void){return status;}',
        }
        shared_sources={
            'object':'int status=7; int lib_call(void){return status;}',
            'function':'int status(void){return 7;} int lib_call(void){return status();}',
            'ifunc':'static int i(void){return 7;} static void*r(void){return i;} int status(void)__attribute__((ifunc("r"))); int lib_call(void){return status();}',
            'tls':'__thread int status=7; int lib_call(void){return status;}',
        }
        for own_kind,source in own_sources.items():
            own=self.cobj('own-type',source,['-fPIC'])
            for shared_kind,definition in shared_sources.items():
                obj=self.cobj('library-type',definition,['-fPIC']);lib=self.root/'types.so';self.checked(['gcc','-shared',obj,'-o',lib])
                same=(own_kind.replace('weak','object')==shared_kind or own_kind in ['function','ifunc'] and shared_kind in ['function','ifunc'])
                for first in [True,False]:
                    objects=[main,own,lib] if first else [lib,main,own]
                    valid=first or (own_kind=='tls')==(shared_kind=='tls')
                    for reference in [True,False]:
                        path=self.executable('bald',objects,['-Wl,--no-as-needed'],reference=reference,success=valid)
                        if not valid:self.assertIn(b'TLS',self.last_executable_result.stderr);continue
                        table=symbols(path,'.dynsym');self.assertEqual('status' in table and table['status'][3]!=0,same or not first,(own_kind,shared_kind,first,reference))
                        if first:
                            run=self.tool([path]);self.assertEqual((run.returncode,run.stdout),(0,b'5 5\n' if same else b'5 7\n'),(own_kind,shared_kind,run.stderr))
                if own_kind=='object' and shared_kind=='function':
                    # LLD deliberately exports this conflicting regular body.
                    for reference in [True,False]:
                        path=self.executable('ld.lld',[main,own,lib],['-Wl,--no-as-needed'],reference=reference)
                        self.assertNotEqual(symbols(path,'.dynsym')['status'][3],0)
                    path=self.executable('bald',[main,own,lib],['-Wl,--no-as-needed'],warm=True)
                    old=path.read_bytes();self.executable('bald',[main,own,lib],['-Wl,--no-as-needed'],warm=True)
                    fresh=self.executable('bald',[main,own,lib],['-Wl,--no-as-needed','-Wl,--incremental'],output='fresh-types')
                    self.assertEqual(old,path.read_bytes());self.assertEqual(old,fresh.read_bytes())

    def test_f1263_gnu_checks_losing_shared_tls_definitions(self):
        main=self.obj('tls-check-main','.globl _start\n_start: ret\n')
        regular=self.obj('tls-check-regular','.globl _start\n_start: ret\n.data\n.globl xv\n.type xv,@object\nxv:.quad 3\n')
        tls=self.shared('tls-check','.section .tdata,"awT",@progbits\n.globl xv\n.type xv,@tls_object\nxv:.quad 1\n')
        ordinary=self.shared('data-check','.data\n.globl xv\n.type xv,@object\nxv:.quad 2\n')
        for flavor in ['bald','ld.lld']:
            for root in [main,regular]:
                for libraries in [[ordinary,tls],[tls,ordinary]]:
                    for flags in [['--no-as-needed'],['--as-needed']]:
                        valid=flavor=='ld.lld' or root==regular or flags==['--as-needed']
                        for reference in [True,False]:
                            result,path=self.link(flavor,[root,*libraries],flags,reference=reference,warm=not reference)
                            self.assertEqual(result.returncode==0,valid,(flavor,root,libraries,flags,result.stderr))
                            if not valid:self.assertIn(b'TLS',result.stderr);self.assertIn(b'xv',result.stderr)
                        self.compare(flavor,[root,*libraries],flags,success=valid)

    def test_f1264_gnu_weak_common_library_chronology_and_hidden_binding(self):
        main=self.cobj('ordered-main','#include <stdio.h>\nextern int xa; int main(){printf("%d\\n",xa);}')
        common=self.cobj('ordered-common','int xa;', ['-fcommon'])
        for hidden in [False,True]:
            weak=self.cobj('ordered-weak','__attribute__((weak'+(',visibility("hidden")' if hidden else '')+')) int xa=3;')
            for name,source in [('initialized','int xa=7;'),('large-bss','int xa[4];')]:
                definition=self.cobj(name,source,['-fPIC','-fno-common']);lib=self.root/(name+'.so');self.checked(['gcc','-shared',definition,'-o',lib])
                for objects,expected in [([lib,weak,common],0),([lib,common,weak],3 if name=='initialized' or hidden else 0),([weak,lib,common],0)]:
                    for reference in [True,False]:
                        path=self.executable('bald',[main,*objects],['-Wl,--no-as-needed'],reference=reference);run=self.tool([path])
                        self.assertEqual((run.returncode,run.stdout),(0,str(expected).encode()+b'\n'),(hidden,name,objects,run.stderr))
                        self.assertEqual(symbols(path)['xa'][5],16 if name=='large-bss' and objects==[lib,common,weak] and not hidden else 4,(hidden,name,objects))

    def test_f1266_lld_common_only_inherits_adjacent_shared_state(self):
        main=self.obj('size-main','.globl _start\n_start: ret\n.data\n.quad xa\n')
        lib=self.shared('size-provider','.data\n.globl xa\n.type xa,@object\n.size xa,8\nxa:.quad 1\n')
        weak=self.obj('size-weak','.data\n.weak xa\n.type xa,@object\n.size xa,8\nxa:.quad 2\n')
        common=self.obj('size-common','.comm xa,4,4\n')
        for objects,size in [([lib,weak,common],4),([weak,lib,common],4),([lib,common,weak],8),([weak,common,lib],8),([common,lib,weak],8),([lib,common],8)]:
            for mode in [[],['-pie'],['-shared']]:
                for reference in [True,False]:
                    result,path=self.link('ld.lld',[main,*objects],mode,reference=reference,warm=not reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(symbols(path)['xa'][5],size,(objects,mode))
                self.compare('ld.lld',[main,*objects],mode)

    def test_f1255_weak_default_versions_resolve_by_binding(self):
        main=self.obj('version-main','.globl _start\n_start: mov xa@GOTPCREL(%rip),%rax\n mov (%rax),%edi\n mov $60,%eax\n syscall\n')
        script=self.root/'versions.map';script.write_text('V1 { global: xa*; }; V2 { global: xa*; } V1; V3 { global: xa*; } V2;')
        for weak in [True,False]:
            one=self.obj('one','.data\n.globl xa_1\nxa_1:.long 7\n.symver xa_1,xa@@V1\n')
            two=self.obj('two','.data\n'+('.weak' if weak else '.globl')+' xa_2\nxa_2:.long 11\n.symver xa_2,xa@@V2\n')
            for flavor in ['bald','ld.lld']:
                for objects in [[one,two],[two,one]]:
                    for mode in [[],['-shared','--version-script='+str(script)]]:
                        for reference in [True,False]:
                            result,path=self.link(flavor,[main,*objects],mode,reference=reference,warm=not reference)
                            self.assertEqual(result.returncode==0,weak,(flavor,objects,mode,result.stderr))
                            if weak and not mode:self.assertEqual(self.tool([path]).returncode,7)
                        self.compare(flavor,[main,*objects],mode,success=weak)
        # A weak default between two strong defaults must not hide the collision.
        three=self.obj('three','.data\n.globl xa_3\nxa_3:.long 13\n.symver xa_3,xa@@V3\n')
        weak=self.obj('weak','.data\n.weak xa_2\nxa_2:.long 11\n.symver xa_2,xa@@V2\n')
        for flavor in ['bald','ld.lld']:
            self.compare(flavor,[main,one,weak,three],['--version-script='+str(script)],success=False)

    def test_f1258_lazy_original_transfers_weak_binding_to_wrapper(self):
        main=self.obj('weak-main','.globl _start\n_start: ret\n.weak xa\n.data\n.quad xa\n')
        unused=self.obj('unused-main','.globl _start\n_start: ret\n')
        original=self.obj('lazy-original','.data\n.globl xa\nxa:.quad 0x111\n')
        wrapper=self.obj('lazy-wrapper','.data\n.globl __wrap_xa\n__wrap_xa:.quad 0x333\n')
        a=self.root/'original.a';w=self.root/'wrapper.a'
        self.checked(['ar','rcs',a,original]);self.checked(['ar','rcs',w,wrapper])
        for m,expected in [(main,False),(unused,True)]:
            for providers in [[a,w],[w,a],['--start-lib',original,wrapper,'--end-lib']]:
                for extra in [[],['-u','__wrap_xa'],['-u','xa'],['-u','__real_xa']]:
                    for reference in [True,False]:
                        result,path=self.link('ld.lld',[m,*providers],['--wrap=xa',*extra],reference=reference,warm=not reference)
                        self.assertEqual(result.returncode,0,result.stderr)
                        sym=symbols(path).get('__wrap_xa')
                        self.assertEqual(sym is not None and sym[3]!=0,expected or bool(extra) and extra[1]!='__real_xa',(providers,extra,sym))
                    self.compare('ld.lld',[m,*providers],['--wrap=xa',*extra])

    def test_f1238_excluded_global_definition_keeps_discarded_provenance(self):
        obj=self.obj('excluded','.globl _start\n_start: ret\n.data\n.globl pointer\npointer:.quad hidden\n.section .omit,"ae",@progbits\n.globl hidden\nhidden:.quad 17\n')
        unused=self.obj('unused','.globl _start\n_start: ret\n.section .omit,"ae",@progbits\n.globl hidden\nhidden:.quad 17\n')
        live=self.obj('live','.data\n.globl hidden\nhidden:.quad 23\n')
        for flavor in ['bald','ld.lld']:
            for mode in [[],['-pie'],['-shared']]:
                for reference in [True,False]:
                    # GNU shared output historically permits this; F256's
                    # deliberate safety policy rejects a surviving dangling
                    # reference instead of synthesizing an import from it.
                    if reference and flavor=='bald' and mode==['-shared']:continue
                    result,path=self.link(flavor,[obj],mode,reference=reference,warm=not reference)
                    imported=flavor=='ld.lld' and mode==['-shared']
                    self.assertEqual(result.returncode==0,imported,(flavor,mode,reference,result.stderr))
                    if imported:
                        table=symbols(path,'.dynsym');self.assertEqual(table['hidden'][0],1);self.assertEqual(table['hidden'][3],0)
                    else:self.assertTrue(b'hidden' in result.stderr and (b'discard' in result.stderr or b'undefined' in result.stderr),result.stderr)
                self.compare(flavor,[obj],mode,success=flavor=='ld.lld' and mode==['-shared'])
                self.compare(flavor,[unused],mode)
                for providers in [[obj,live],[live,obj]]:
                    excluded_first=providers[0]==obj
                    valid=not(flavor=='ld.lld' and excluded_first and mode!=['-shared'])
                    for reference in [True,False]:
                        result,path=self.link(flavor,providers,mode,reference=reference,warm=not reference)
                        self.assertEqual(result.returncode==0,valid,(flavor,providers,mode,reference,result.stderr))
                        if valid and flavor=='ld.lld' and excluded_first:
                            self.assertEqual(symbols(path,'.dynsym')['hidden'][:4],(1,0,0,0))
                    self.compare(flavor,providers,mode,success=valid)
                    if not valid:
                        result,path=self.link(flavor,providers,[*mode,'--noinhibit-exec'])
                        self.assertEqual(result.returncode,0,result.stderr)
                        image=elf(path);address=symbols(path)['pointer'][4]
                        self.assertEqual(struct.unpack_from('<Q',image['sections']['.data'][1])[0],0)
                        for name,(header,data) in image['sections'].items():
                            if header[1]==4:self.assertNotIn(address,[off for off,info,addend in struct.iter_unpack('<QQq',data)])
                if mode==['-shared'] and flavor=='bald':
                    result,path=self.link(flavor,[obj],[*mode,'--noinhibit-exec'])
                    self.assertEqual(result.returncode,0,result.stderr);image=elf(path)
                    header,data=image['sections']['.data'];self.assertEqual(struct.unpack_from('<Q',data)[0],0)
                    for name,(rel_header,records) in image['sections'].items():
                        if name.startswith('.rela'):
                            self.assertNotIn(header[3],[offset for offset,info,addend in struct.iter_unpack('<QQq',records)])
            self.compare(flavor,[obj],['-r'])
        # GNU undefined globals preserve A under recovery; unlike discarded
        # LOCAL fields, the global's original nonzero addend is not erased.
        addend=self.obj('excluded-addend','.globl _start\n_start:ret\n.data\n.globl pointer\npointer:.quad hidden+7\n.section .omit,"ae",@progbits\n.globl hidden\nhidden:.quad 17\n')
        for flavor in ['bald','ld.lld']:
            for mode in [[],['-pie'],*([['-shared']] if flavor=='bald' else [])]:
                for reference in [True,False]:
                    result,path=self.link(flavor,[addend],[*mode,'--noinhibit-exec'],reference=reference,warm=not reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(struct.unpack_from('<Q',elf(path)['sections']['.data'][1])[0],7)
        # Preserve F256's deliberate personality split: LLD's shared import
        # is strong and can be interposed, while -z defs still refuses it.
        reader=self.obj('excluded-reader','.globl read_value\n.type read_value,@function\nread_value:mov pointer@GOTPCREL(%rip),%rax\nmov (%rax),%rax\nmov (%rax),%eax\nret\n.data\n.globl pointer\npointer:.quad hidden\n.section .omit,"ae",@progbits\n.globl hidden\nhidden:.quad 17\n')
        provider=self.shared('excluded-provider','.data\n.globl hidden\nhidden:.quad 42\n')
        for reference in [True,False]:
            for extra in [[],['--noinhibit-exec']]:
                result,path=self.link('ld.lld',[reader],['-shared',*extra],reference=reference,warm=not reference)
                self.assertEqual(result.returncode,0,result.stderr)
                image=elf(path);table=symbols(path,'.dynsym');self.assertEqual(table['hidden'][:4],(1,0,0,0))
                at=symbols(path)['pointer'][4]
                records=[(off,info&0xffffffff) for name,(header,data) in image['sections'].items() if header[1]==4 for off,info,addend in struct.iter_unpack('<QQq',data)]
                self.assertIn((at,1),records)
                run=subprocess.run([sys.executable,'-c','import ctypes,sys;assert ctypes.CDLL(sys.argv[1]).read_value()==42',str(path)],env=dict(os.environ,LD_PRELOAD=str(provider)),capture_output=True,timeout=30)
                self.assertEqual(run.returncode,0,run.stderr)
            result,_=self.link('ld.lld',[reader],['-shared','-z','defs'],reference=reference,warm=not reference)
            self.assertNotEqual(result.returncode,0);self.assertIn(b'hidden',result.stderr)

        # A discarded GLOBAL also remains a strong demand when its only
        # surviving use is metadata. GNU rejects that demand; LLD permits
        # nonallocated references and writes its normal metadata value.
        for holder in ['.debug_info','.mymeta']:
            for typed in [False,True]:
                declaration=('.type hidden,@object\n.size hidden,8\n' if typed else '')
                definition='.section .omit,"ae",@progbits\n.globl hidden\n'+declaration+'hidden:.quad 17\n'
                use='.globl _start\n_start:ret\n.section '+holder+',"",@progbits\n.quad hidden\n'
                same=self.obj('metadata-self',use+definition)
                ref=self.obj('metadata-ref',use);owner=self.obj('metadata-owner',definition)
                for objects in [[same],[ref,owner],[owner,ref]]:
                    for flavor in ['bald','ld.lld']:
                        for mode in [[],['-pie']]:
                            for reference in [True,False]:
                                result,path=self.link(flavor,objects,mode,reference=reference,warm=not reference)
                                self.assertEqual(result.returncode==0,flavor=='ld.lld',(holder,typed,objects,mode,reference,result.stderr))
                                if flavor=='bald':self.assertIn(b'hidden',result.stderr)
                            self.compare(flavor,objects,mode,success=flavor=='ld.lld')



    def test_f1251_tls_shared_definition_does_not_displace_common(self):
        lib=self.shared('tls','.section .tdata,"awT",@progbits\n.globl xv\n.type xv,@tls_object\n.size xv,8\nxv:.quad 9\n')
        main=self.obj('common','.comm xv,4,4\n.globl _start\n_start: movl $5,xv(%rip)\n movl xv(%rip),%edi\n movl $60,%eax\n syscall\n')
        for reference in [True,False]:
            result,path=self.link('bald',[main,lib],['--no-as-needed'],reference=reference,warm=not reference)
            self.assertEqual(result.returncode,0,result.stderr)
            sym=symbols(path)['xv'];self.assertEqual((sym[1],sym[5]),(1,4));self.assertNotEqual(sym[3],0)
            self.assertNotIn('xv',symbols(path,'.dynsym'))
        self.compare('bald',[main,lib],['--no-as-needed'])
        # An initialized non-TLS provider still displaces COMMON.
        data=self.shared('data','.data\n.globl xv\n.type xv,@object\n.size xv,8\nxv:.quad 9\n')
        result,path=self.link('bald',[main,data],['--no-as-needed'])
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertIn('xv',symbols(path,'.dynsym'))

    def test_f1252_lld_forced_undefined_does_not_satisfy_library(self):
        main=self.obj('main','.globl _start\n_start: ret\n')
        lib=self.shared('undefined','.data\n.quad missing\n')
        for flavor in ['bald','ld.lld']:
            for force in [[],['-u','missing'],['--undefined=missing']]:
                for reference in [True,False]:
                    result,path=self.link(flavor,[main,lib],['--no-allow-shlib-undefined',*force],reference=reference,warm=not reference)
                    expected=flavor=='bald' and bool(force)
                    self.assertEqual(result.returncode==0,expected,(flavor,force,result.stderr))
                    if not expected:self.assertIn(b'missing',result.stderr)
        provider=self.obj('provider','.data\n.globl missing\nmissing:.quad 7\n')
        self.compare('ld.lld',[main,provider,lib],['-u','missing'])

    def test_f1241_forced_real_name_extracts_and_roots_original(self):
        main=self.obj('root','.globl _start\n_start: ret\n')
        original=self.obj('original','.section .text.foo,"ax",@progbits\n.globl foo\nfoo: ret\n')
        wrapper=self.obj('wrapper','.section .text.wrap,"ax",@progbits\n.globl __wrap_foo\n__wrap_foo: ret\n')
        archive=self.root/'both.a';self.checked(['ar','rcs',archive,original,wrapper])
        for gc in [[],['--gc-sections']]:
            for root,kept in [('__real_foo','foo'),('__wrap_foo','__wrap_foo')]:
                for reference in [True,False]:
                    result,path=self.link('ld.lld',[main,archive],['--wrap=foo','-u',root,*gc],reference=reference,warm=not reference)
                    self.assertEqual(result.returncode,0,result.stderr)
                    table=symbols(path);self.assertIn(kept,table);self.assertNotEqual(table[kept][3],0)
                self.compare('ld.lld',[main,archive],['--wrap=foo','-u',root,*gc])
        # The original's binding is captured before the real alias's force:
        # eager weak bodies become GLOBAL, but their wrappers remain weak;
        # an unextracted Lazy reached only weakly remains unextracted.
        for weak_definition in [False,True]:
            original=self.obj('real-body','.section .text.foo,"ax",@progbits\n'+('.weak' if weak_definition else '.globl')+' foo\nfoo: ret\n')
            archive=self.root/'real-body.a';archive.unlink(missing_ok=True);self.checked(['ar','rcs',archive,original])
            for weak_reference in [False,True]:
                root=self.obj('real-main','.globl _start\n_start: ret\n'+('.weak foo\n.data\n.quad foo\n' if weak_reference else ''))
                for lazy in [False,True]:
                    for gc in [[],['--gc-sections']]:
                        for reference in [True,False]:
                            result,path=self.link('ld.lld',[root,archive if lazy else original],['--wrap=foo','-u','__real_foo',*gc],reference=reference,warm=not reference)
                            # A strong eager original supplies strong binding to
                            # its wrapper even when the source reference is weak.
                            # With GC that unrooted data reference disappears.
                            missing_wrapper=weak_reference and not weak_definition and not lazy and not gc
                            self.assertEqual(result.returncode==0,not missing_wrapper,(weak_definition,weak_reference,lazy,gc,reference,result.stderr))
                            if missing_wrapper:
                                self.assertIn(b'__wrap_foo',result.stderr)
                                continue
                            table=symbols(path)
                            kept=not lazy or not weak_reference
                            if kept:
                                self.assertIn('foo',table)
                                self.assertEqual(table['foo'][0],1);self.assertNotEqual(table['foo'][3],0)
                            else:
                                # LLD omits this unused original spelling; a
                                # retained WEAK/UND zero is equally unbound and
                                # must not imply that its archive body was read.
                                if 'foo' in table:self.assertEqual(table['foo'],(2,0,0,0,0,0))
                                if not gc:self.assertEqual(table['__wrap_foo'],(2,0,0,0,0,0))
                                why=self.root/'weak-real.why'
                                reported,image=self.link('ld.lld',[root,archive],['--wrap=foo','-u','__real_foo',*gc,'--why-extract='+str(why)],reference=reference,warm=not reference)
                                self.assertEqual(reported.returncode,0,reported.stderr)
                                self.assertEqual(why.read_text().splitlines(),['reference\textracted\tsymbol'])


if __name__=='__main__':unittest.main(verbosity=2)
