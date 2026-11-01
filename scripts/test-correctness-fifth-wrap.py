#!/usr/bin/env python3
"""F152: one wrap mapping across calls, script reads, archives and LTO."""
import os
import platform
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf
from reference_lld import reference_lld
BALD=str(Path(sys.argv.pop(1)).resolve());LLD=str(reference_lld('ld.lld'))

@unittest.skipUnless(sys.platform=='linux' and platform.machine()=='x86_64', 'requires x86-64 Linux toolchains')
class Wrap(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory(prefix='bald-f152-');self.addCleanup(t.cleanup);self.root=Path(t.name)
        for n in ['ld','ld.lld']:(self.root/n).symlink_to(BALD)
        self.commands={'gnu':['ld'],'lld':[LLD],'bald-gnu':[self.root/'ld','--no-fork'],
                       'bald-lld':[self.root/'ld.lld','--no-fork']}

    def run_tool(self,args,cache=False,ok=True):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,timeout=90,
                         env=dict(os.environ,BALD_CACHE=str(self.root/'cache') if cache else '0'))
        if ok:self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'))
        return r

    def obj(self,name,text,mode=None):
        p=self.root/name;p.write_text(text);out=p.with_suffix('.o')
        self.run_tool(['clang','-c','-O0','-fno-pic','-fno-pie',*([mode] if mode else []),p,'-o',out]);return out

    def entry(self,target):
        return self.obj('entry-'+target+'.s',f'.text\n.globl _start\n_start: call {target}\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')

    def link(self,driver,objects,flags=(),cache=False):
        out=self.root/'image'
        result=self.run_tool([*self.commands[driver],*flags,*(['--stats'] if cache else []),*objects,'-o',out],cache)
        if cache and os.environ.get('BALD_AUDIT_LOG'):
            with open(os.environ['BALD_AUDIT_LOG'],'ab') as log:log.write(result.stderr+b'\n')
        return self.run_tool([out],ok=False).returncode,Elf(out).symbols()

    def test_native_call_and_alias_read_names_across_archive_orders(self):
        entry=self.entry('callfoo')
        same=self.obj('same.c','int foo(void){return 3;} int callfoo(void){return foo();}\n')
        split=self.obj('split.c','int foo(void); int callfoo(void){return foo();}\n')
        real=self.obj('real.c','int foo(void){return 3;}\n')
        wrapper=self.obj('wrap.c','int __real_foo(void); int __wrap_foo(void){return __real_foo()+10;}\n')
        archive=self.root/'wrappers.a';self.run_tool(['llvm-ar','rcs',archive,wrapper,real])
        for lld in [False,True]:
            reference='lld' if lld else 'gnu';candidate='bald-lld' if lld else 'bald-gnu'
            for same_file in [False,True]:
                for archived in [False,True]:
                    objects=[entry,same if same_file else split]
                    objects+=['--start-group',archive,'--end-group'] if archived else ([wrapper] if same_file else [wrapper,real])
                    # A same-file provider and an archived real provider must
                    # not turn a real reference into another wrapper demand.
                    for reverse in [False,True]:
                        inputs=objects if not reverse else [objects[1],objects[0],*objects[2:]]
                        expected,_=self.link(reference,inputs,['--wrap=foo','--gc-sections'])
                        self.assertEqual(expected,3 if same_file and not lld else 13)
                        actual,_=self.link(candidate,inputs,['--wrap=foo','--gc-sections'])
                        self.assertEqual(actual,expected,(lld,same_file,archived,reverse))
            alias_entry=self.entry('alias')
            for spelling,target in [('cli','foo'),('cli','__real_foo'),('script','foo'),('script','__real_foo')]:
                if spelling=='cli':flags=['--defsym=alias='+target]
                else:
                    script=self.root/'alias.ld';script.write_text('alias = '+target+';\n');flags=[script]
                flags=['--wrap=foo',*flags]
                expected,refsyms=self.link(reference,[alias_entry,wrapper,real],flags)
                actual,syms=self.link(candidate,[alias_entry,wrapper,real],flags)
                self.assertEqual(actual,expected)
                self.assertEqual(syms['alias'][0],syms['__wrap_foo' if target=='foo' else 'foo'][0])
                # Toggle wrapping on the same output/cache; retained answers
                # must match an uncached link under the same option history.
                for wraps in [[],['--wrap=foo'],[],['--wrap=foo']]:
                    base=['--gc-sections','--defsym=alias=foo',*wraps]
                    warm,_=self.link(candidate,[alias_entry,wrapper,real],base,True)
                    repeated,_=self.link(candidate,[alias_entry,wrapper,real],base,True)
                    self.assertEqual(repeated,warm)
                    fresh,_=self.link(candidate,[alias_entry,wrapper,real],base)
                    self.assertEqual(warm,fresh)

            # Removing the actual wrapper provider must fail without
            # publishing a stale successful image; restoring it is usable.
            flags=['--gc-sections','--wrap=foo','--defsym=alias=foo']
            self.link(candidate,[alias_entry,wrapper,real],flags,True)
            before=(self.root/'image').read_bytes()
            failed=self.run_tool([*self.commands[candidate],*flags,alias_entry,real,'-o',self.root/'image'],True,False)
            self.assertNotEqual(failed.returncode,0)
            if lld:
                self.assertEqual((self.root/'image').read_bytes(),before)
            else:
                self.assertFalse((self.root/'image').exists()) # GNU removes stale output on failure.
            restored,_=self.link(candidate,[alias_entry,wrapper,real],flags,True)
            fresh,_=self.link(candidate,[alias_entry,wrapper,real],flags)
            self.assertEqual(restored,fresh)

    def test_missing_wrappers_and_already_prefixed_names_map_once(self):
        entry=self.entry('foo')
        real=self.obj('real.c','int foo(void){return 3;}\n')
        wrapper=self.obj('wrap.c','int __real_foo(void); int __wrap_foo(void){return __real_foo()+10;}\n')
        deep=self.obj('deep.c','int __real___wrap_foo(void); int __wrap___wrap_foo(void){return __real___wrap_foo()+100;}\n')
        for lld in [False,True]:
            reference='lld' if lld else 'gnu';candidate='bald-lld' if lld else 'bald-gnu'
            for driver in [reference,candidate]:
                r=self.run_tool([*self.commands[driver],'--wrap=foo',entry,real,'-o',self.root/'missing'],ok=False)
                self.assertNotEqual(r.returncode,0);self.assertIn(b'__wrap_foo',r.stderr)
            for wraps in [['--wrap=foo','--wrap=__wrap_foo'],['--wrap=__wrap_foo','--wrap=foo']]:
                expected,_=self.link(reference,[entry,real,wrapper,deep],wraps)
                actual,_=self.link(candidate,[entry,real,wrapper,deep],wraps)
                self.assertEqual(actual,expected,(lld,wraps))

    def test_full_and_thin_ir_and_native_provider_wraps(self):
        plugin=Path(subprocess.check_output([os.environ.get('LLVM_CONFIG','llvm-config'),'--libdir'],text=True).strip())/'LLVMgold.so'
        entry=self.entry('callfoo')
        for mode in ['-flto=full','-flto=thin']:
            for ir_provider in [False,True]:
                caller=self.obj('caller.c','int foo(void); int callfoo(void){return foo();}\n',mode)
                real=self.obj('real.c','int foo(void){return 3;}\n',mode if ir_provider else None)
                wrapper=self.obj('wrapper.c','int __real_foo(void); int __wrap_foo(void){return __real_foo()+10;}\n',mode)
                archive=self.root/'ir.a';archive.unlink(missing_ok=True);self.run_tool(['llvm-ar','rcs',archive,wrapper,real])
                for lld in [False,True]:
                    reference='lld' if lld else 'gnu';candidate='bald-lld' if lld else 'bald-gnu'
                    # LLVMgold supplies the GNU reference ABI. Bald discovers
                    # its installed plugin normally; LLD reads IR itself.
                    ref_flags=[] if lld else ['-plugin',plugin,'-plugin-opt=O0']
                    for archived in [False,True]:
                        inputs=[entry,caller,*(['--start-group',archive,'--end-group'] if archived else [wrapper,real])]
                        flags=['--wrap=foo','--gc-sections']
                        expected,_=self.link(reference,inputs,[*ref_flags,*flags])
                        actual,_=self.link(candidate,inputs,flags)
                        self.assertEqual(expected,3 if not lld and ir_provider and mode=='-flto=full' else 13,(mode,lld,ir_provider,archived))
                        self.assertEqual(actual,13)

if __name__=='__main__':unittest.main()
