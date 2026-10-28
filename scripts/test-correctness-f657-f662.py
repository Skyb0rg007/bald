#!/usr/bin/env python3
"""DSO version/type checks, lazy-version presence, and symbol binding F657–F662."""
from pathlib import Path
import sys
import unittest
from correctness_completion_support import Audit

Audit.binary=Path(sys.argv.pop(1)).resolve()


class SymbolRepairs(Audit):
    def good(self,flavor,objects,flags=(),reference=False,output='out'):
        r,p=self.link(flavor,objects,flags,reference=reference,output=output)
        self.assertEqual(r.returncode,0,r.stderr)
        return p

    def script(self,name,text):
        path=self.root/name
        path.write_text(text)
        return path

    def test_f657_first_nondafault_version_answers_hidden_dso_reference(self):
        user=self.obj('use','.globl dp\ndp: call s3@PLT\nret\n')
        libu=self.good('bald',[user],['-shared','-soname','libu.so'],True,'libu.so')
        provider=self.obj('provide','.globl s3v\n.symver s3v,s3@VA\ns3v: mov $7,%eax\nret\n')
        main=self.obj('main','.globl _start,s3\n.hidden s3\ns3: mov $5,%eax\nret\n_start: call dp@PLT\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for first in [True,False]:
            version=self.script('v.map',('' if first else 'PRE {}; ')+ 'VA { global: s3; local: *; };')
            libv=self.good('bald',[provider],['-shared','-soname','libv.so','--version-script',version],True,'libv.so')
            for reference in [True,False]:
                r,p=self.link('bald',[main,libu,libv],['-pie','-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',self.root],reference=reference)
                self.assertEqual(r.returncode==0,first,r.stderr)
                if first:self.assertEqual(self.tool([p]).returncode,7)

    def test_f658_unrelated_version_name_cannot_excuse_hidden_definition(self):
        user=self.obj('use','.globl dp,s2v\ndp: call s1@PLT\nret\n.symver s2v,s2@@VA\ns2v: ret\n')
        versions=self.script('u.map','VA { global: dp; s2; local: *; };')
        dso=self.good('bald',[user],['-shared','--version-script',versions,'-soname','libu.so'],True,'libu.so')
        for flavor,hidden in [('ld.lld',True),('bald',False)]:
            main=self.obj('main',('.hidden s1\n' if hidden else '')+'.globl s1,_start\ns1: ret\n_start: call dp@PLT\n.symver r2,s2@VA\n.data\n.quad r2\n')
            policy=[] if hidden else ['--version-script',self.script('e.map','{ global: _start; local: *; };')]
            for reference in [True,False]:
                r,_=self.link(flavor,[main,dso],['-pie',*policy],reference=reference)
                self.assertNotEqual(r.returncode,0,r.stderr)
                self.assertTrue(b'non-exported' in r.stderr or b'local symbol' in r.stderr,r.stderr)

    def test_f659_library_tls_reference_mismatches_are_gnu_errors(self):
        for tls_reference in [True,False]:
            load='mov x@GOTTPOFF(%rip),%rax' if tls_reference else 'mov x@GOTPCREL(%rip),%rax'
            libobj=self.obj('lib','.globl f\nf: '+load+'\nret\n')
            dso=self.good('bald',[libobj],['-shared','-soname','libt.so'],True,'libt.so')
            definition='.data\n.type x,@object\nx: .quad 1' if tls_reference else '.section .tbss,"awT",@nobits\n.type x,@tls_object\nx: .zero 8'
            main=self.obj('main','.text\n.globl _start,x\n_start: ret\n'+definition+'\n')
            for flavor in ['bald','ld.lld']:
                for reference in [True,False]:
                    r,_=self.link(flavor,[main,dso],['-pie'],reference=reference)
                    self.assertEqual(r.returncode==0,flavor=='ld.lld',r.stderr)
                    if flavor=='bald':self.assertIn(b'TLS',r.stderr)

    def test_f660_lazy_members_count_as_present_without_extraction(self):
        member=self.obj('member','.globl p\np: ret\n')
        archive=self.root/'member.a'
        self.checked(['ar','rcs',archive,member])
        versions=self.script('v.map','VX { global: p; };')
        for objects in [[archive],['--start-lib',member,'--end-lib']]:
            for reference in [True,False]:
                self.good('ld.lld',objects,['-shared','--version-script',versions],reference)
        missing=self.script('absent.map','VX { global: absent; };')
        for reference in [True,False]:
            r,_=self.link('ld.lld',[archive],['-shared','--version-script',missing],reference=reference)
            self.assertNotEqual(r.returncode,0)

    def test_f661_same_version_strong_definitions_conflict(self):
        a=self.obj('a','.globl f1\n.symver f1,foo@V1\nf1: mov $1,%eax\nret\n')
        b=self.obj('b','.globl g1\n.symver g1,foo@@V1\ng1: mov $5,%eax\nret\n')
        version=self.script('v.map','V1 { global: foo; };')
        for reference in [True,False]:
            r,_=self.link('ld.lld',[a,b],['-shared','--version-script',version],reference=reference)
            self.assertNotEqual(r.returncode,0)
            self.assertIn(b'duplicate symbol',r.stderr)
        # Strong compatibility body overrides the weak default body.
        b=self.obj('b','.weak g1\n.symver g1,foo@@V1\ng1: mov $5,%eax\nret\n.globl get\nget: jmp foo@PLT\n')
        main=self.obj('main','.globl _start\n_start: call get@PLT\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for reference in [True,False]:
            dso=self.good('ld.lld',[a,b],['-shared','--version-script',version,'-soname','libv.so'],reference,'libv.so')
            p=self.good('ld.lld',[main,dso],['-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',self.root],reference)
            self.assertEqual(self.tool([p]).returncode,1)

    def test_f662_function_only_binding_keeps_notype_interposable(self):
        main=self.obj('main','.globl _start,foo,bar\nfoo: mov $8,%eax\nret\nbar: mov $9,%eax\nret\n_start: call get@PLT\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        for typed in [False,True]:
            obj=self.obj('library',('.type foo,@function\n' if typed else '')+'.globl foo,bar,get\nfoo: mov $1,%eax\nret\nbar: mov $2,%eax\nret\nget: call foo@PLT\npush %rax\ncall bar@PLT\npop %rcx\nimul $10,%rcx\nadd %rcx,%rax\nret\n')
            for option in ['-Bsymbolic-functions','-Bsymbolic-non-weak-functions']:
                for reference in [True,False]:
                    dso=self.good('ld.lld',[obj],['-shared',option,'-soname','libb.so'],reference,'libb.so')
                    p=self.good('ld.lld',[main,dso],['-E','-dynamic-linker','/lib64/ld-linux-x86-64.so.2','-rpath',self.root],reference)
                    self.assertEqual(self.tool([p]).returncode,19 if typed else 89)


if __name__=='__main__':unittest.main()
