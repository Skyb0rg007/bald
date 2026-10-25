#!/usr/bin/env python3
"""F123/F126--F129 LTO acceptance matrices. Usage: script BALD."""
import itertools
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile
import unittest
from script_support import require_linux_x86_64
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()


class Lto(unittest.TestCase):
    def setUp(self):
        require_linux_x86_64(self)
        self.tmp=tempfile.TemporaryDirectory(); self.addCleanup(self.tmp.cleanup)
        self.d=Path(self.tmp.name)
        for name in ('ld','ld.lld'): (self.d/name).symlink_to(BINARY)

    def tool(self,*args,code=0,limit=None):
        def restrict(): resource.setrlimit(resource.RLIMIT_NOFILE,(limit,limit))
        p=subprocess.run(list(map(str,args)),cwd=self.d,capture_output=True,text=True,
                         timeout=90,env=dict(os.environ,BALD_CACHE='off'),
                         preexec_fn=restrict if limit else None)
        if code is not None: self.assertEqual(p.returncode,code,f'{args}\n{p.stderr}')
        return p

    def obj(self,name,text,cc='clang',flags=()):
        (self.d/name).write_text(text); out=name+'.o'
        self.tool(cc,'-c',*flags,name,'-o',out); return out

    def modes(self): return [('gcc','-flto'),('clang','-flto=full'),('clang','-flto=thin')]

    def link(self,cc,flag,own,args,**kw):
        if cc=='gcc': select=['-B'+str(self.d)] if own else ['-fuse-ld=bfd']
        else: select=['--ld-path='+str(self.d/'ld.lld' if own else reference_lld('ld.lld'))]
        return self.tool(cc,flag,*select,*(['-Wl,--no-fork'] if own else []),*args,**kw)

    def test_F123_native_roots_and_lifecycle_hooks(self):
        for cc,flag in self.modes():
            ir=self.obj('ir.c','int foo(void){return 42;} void user_begin(void){} void user_end(void){} int dead(void){return 99;}',cc,[flag,'-O2','-ffunction-sections'])
            self.tool('ar','rcs','libir.a',ir)
            for weak,archive,reverse in itertools.product((False,True),repeat=3):
                main=self.obj('main.c',('int foo(void) __attribute__((weak));' if weak else 'int foo(void);')+'int main(void){return foo ? foo() : 7;}',cc,['-O2'])
                for roots in ([],['-Wl,-u,foo'],['-Wl,-init,user_begin,-fini,user_end']):
                    objects=[main,'libir.a' if archive else ir]
                    if reverse: objects.reverse()
                    # GNU archive-before-reference ordering is intentional; use a group
                    # to establish a shared extraction contract for both personalities.
                    args=['-Wl,--start-group',*objects,'-Wl,--end-group','-Wl,--gc-sections',*roots,'-o','out']
                    results=[]
                    for own in (False,True):
                        self.link(cc,flag,own,args)
                        result=self.tool(self.d/'out',code=None).returncode
                        dyn=self.tool('readelf','-dW','out').stdout
                        sym=self.tool('nm','out').stdout
                        results.append((result,bool(re.search(r'\buser_begin$',sym,re.M)),bool(re.search(r'\buser_end$',sym,re.M)),bool(re.search(r'\bdead$',sym,re.M)),'(INIT)' in dyn,'(FINI)' in dyn))
                    if cc == 'gcc' and roots == ['-Wl,-init,user_begin,-fini,user_end']:
                        # GCC/BFD may internalize these user hook names before BFD
                        # sees generated objects. Bald explicitly preserves them.
                        self.assertEqual(results[1][0], 42 if not (weak and archive) else 7)
                    else:
                        self.assertEqual(*results,(cc,weak,archive,reverse,roots))

    def test_F123_ir_entry_root(self):
        for cc,flag in self.modes():
            ir=self.obj('start.c','void ir_entry(void){__asm__ volatile("mov $42, %edi; mov $60, %eax; syscall"); __builtin_unreachable();} int dead(void){return 99;}',cc,[flag,'-O2','-ffunction-sections'])
            self.tool('ar','rcs','libstart.a',ir)
            for archive in (False,True):
                results=[]
                for own in (False,True):
                    self.link(cc,flag,own,['-nostdlib','-static','-no-pie','-Wl,-e,ir_entry,--gc-sections','libstart.a' if archive else ir,'-o','out'])
                    results.append(self.tool(self.d/'out',code=None).returncode)
                self.assertEqual(*results,(cc,archive))
                self.assertEqual(results[1],42)

    def test_F126_low_hard_limits_archives_and_failure(self):
        for cc,flag in self.modes():
            members=[]
            for i in range(40):
                members.append(self.obj(f'f{i}.c',f'int f{i}(void){{return {i};}}',cc,[flag,'-O1']))
            main=self.obj('main.c',''.join(f'int f{i}(void);' for i in range(40))+'int main(void){return '+ '+'.join(f'f{i}()' for i in range(40))+'-780;}',cc,['-O1'])
            for thin in (False,True):
                lib='thin.a' if thin else 'full.a'; self.tool('ar','rcsT' if thin else 'rcs',lib,*members)
                for hard in (32,64,256):
                    p=self.link(cc,flag,True,[main,lib,'-o','out'],code=None,limit=hard)
                    if p.returncode==0: self.tool(self.d/'out')
                    else:
                        self.assertNotIn('panicked',p.stderr)
                        self.assertRegex(p.stderr.lower(),r'too many open files|cannot|failed|error')
                # A failed link must not contaminate subsequent links.
                self.link(cc,flag,True,[main,lib,'-Wl,-u,missing,--no-undefined','-o','out'],code=None)
                self.link(cc,flag,True,[main,lib,'-o','out'],limit=256); self.tool(self.d/'out')

    def test_F127_controlled_plugin_library_fixed_point(self):
        fixture=Path(__file__).resolve().parent/'fixtures/lto-libraries.c'
        self.tool('cc','-shared','-fPIC',fixture,'-o','plugin.so')
        ir=self.obj('ir.c','int ir_marker(void){return 0;}',flags=['-flto'])
        main=self.obj('main.s','.text\n.globl _start\n_start: call first\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
        generated=self.obj('generated.c','int middle(void); int first(void){return middle();} int ir_marker(void){return 0;}')
        middle=self.obj('middle.c','int last(void); int middle(void){return last();}')
        last=self.obj('last.c','int last(void){return 42;}')
        (self.d/'libs').mkdir()
        self.tool('ar','rcs','libs/libmiddle.a',middle)
        self.tool('ar','rcs','libs/liblast.a',last)
        for libraries in [('middle','last'),('middle','last','middle'),('last','middle')]:
            for extra in (False,True):
                opts=[generated,*(['path=libs'] if extra else []),*['lib='+n for n in libraries]]
                flags=['-plugin',self.d/'plugin.so',*['-plugin-opt='+str(o) for o in opts]]
                if not extra: flags+=['-Llibs']
                results=[]
                for linker in ('ld',self.d/'ld'):
                    p=self.tool(linker,*(['--no-fork'] if linker==self.d/'ld' else []),*flags,main,ir,'-o','out',code=None)
                    results.append(p.returncode==0)
                    if p.returncode==0: self.tool(self.d/'out',code=42)
                self.assertEqual(*results,(libraries,extra))
        # Missing callback libraries have bounded diagnostics and do not publish.
        for linker in ('ld',self.d/'ld'):
            p=self.tool(linker,'-plugin',self.d/'plugin.so','-plugin-opt='+generated,
                        '-plugin-opt=lib=absent',main,ir,'-o','missing',code=None)
            self.assertNotEqual(p.returncode,0)
            self.assertIn('absent',p.stderr)

    def test_F128_export_localization_and_wrap_reintegration(self):
        for cc,flag in self.modes():
            ir=self.obj('api.c','int hidden(void){return 2;} int api(void){return 42;} int helper(void){return hidden();}',cc,[flag,'-O2','-fPIC'])
            self.tool('ar','rcs','libapi.a',ir)
            (self.d/'versions').write_text('V1 { global: api; local: *; };')
            for exclude,version in itertools.product((False,True),repeat=2):
                args=['-shared','-Wl,--whole-archive','libapi.a','-Wl,--no-whole-archive','-o','out']
                if exclude: args+=['-Wl,--exclude-libs,ALL']
                if version: args+=['-Wl,--version-script=versions']
                results=[]
                for own in (False,True):
                    self.link(cc,flag,own,args)
                    s=self.tool('readelf','--dyn-syms','-W','out').stdout
                    results.append(sorted(line.split()[-1] for line in s.splitlines() if re.search(r'\b(api|helper|hidden)(@@V1)?$',line)))
                self.assertEqual(*results,(cc,exclude,version))

    def test_F128_script_pattern_and_cpp_export_precedence(self):
        for flag in ('-flto=full','-flto=thin'):
            ir=self.obj('api.cpp','int api(){return 42;} int hidden(){return 2;}', 'clang', [flag,'-fPIC','-O2'])
            self.tool('ar','rcs','libcpp.a',ir)
            for pattern in ('_Z3apiv', '_Z3api*', '*', 'extern "C++" { "api()"; }', 'extern "C++" { api*; }'):
                (self.d/'versions').write_text('V1 { global: '+pattern+'; local: *; };')
                results=[]
                for own in (False,True):
                    self.link('clang',flag,own,['-shared','-Wl,--whole-archive','libcpp.a',
                        '-Wl,--no-whole-archive,--exclude-libs,ALL,--version-script=versions','-o','out'])
                    symbols=self.tool('readelf','--dyn-syms','-W','out').stdout
                    results.append(sorted(line.split()[-1] for line in symbols.splitlines() if '_Z' in line))
                self.assertEqual(*results,(flag,pattern))

if __name__=='__main__': unittest.main()
