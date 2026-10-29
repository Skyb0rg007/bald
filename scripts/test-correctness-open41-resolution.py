#!/usr/bin/env python3
"""Reference-backed policies for the oldest open resolution backlog (2026-10-29)."""
from pathlib import Path
import struct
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
                for extra in [[],['-u','__wrap_xa']]:
                    for reference in [True,False]:
                        result,path=self.link('ld.lld',[m,*providers],['--wrap=xa',*extra],reference=reference,warm=not reference)
                        self.assertEqual(result.returncode,0,result.stderr)
                        sym=symbols(path).get('__wrap_xa')
                        self.assertEqual(sym is not None and sym[3]!=0,expected or bool(extra),(providers,extra,sym))
                    self.compare('ld.lld',[m,*providers],['--wrap=xa',*extra])

    def test_f1238_excluded_global_definition_keeps_discarded_provenance(self):
        obj=self.obj('excluded','.globl _start\n_start: ret\n.data\n.quad hidden\n.section .omit,"ae",@progbits\n.globl hidden\nhidden:.quad 17\n')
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
                    self.assertNotEqual(result.returncode,0,(flavor,mode,result.stderr))
                    self.assertTrue(b'hidden' in result.stderr and (b'discard' in result.stderr or b'undefined' in result.stderr),result.stderr)
                self.compare(flavor,[obj],mode,success=False)
                self.compare(flavor,[unused],mode)
                self.compare(flavor,[obj,live],mode)
            self.compare(flavor,[obj],['-r'])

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


if __name__=='__main__':unittest.main(verbosity=2)
