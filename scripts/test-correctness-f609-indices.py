#!/usr/bin/env python3
"""LLD archive module IDs, companion files and distributed ThinLTO consumption."""
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from reference_lld import reference_lld

BINARY=Path(sys.argv.pop(1)).resolve()
class Indices(unittest.TestCase):
    def setUp(self):
        temporary=tempfile.TemporaryDirectory(prefix='bald-f609-');self.addCleanup(temporary.cleanup)
        self.root=Path(temporary.name)
        self.env=dict(os.environ,BALD_CACHE='off',RAYON_NUM_THREADS='1')
    def run_tool(self,args,cwd=None):
        p=subprocess.run(list(map(str,args)),cwd=cwd or self.root,env=self.env,capture_output=True,timeout=90)
        self.assertEqual(p.returncode,0,(args,p.stderr));self.assertNotIn(b'panicked at',p.stderr);return p
    def fixture(self,target,darwin=False,thin=False):
        for name,source in [('a','int b(int); int f(void){return b(2);}'),('b','__attribute__((always_inline)) int b(int x){return x*3;}'),('c','int unused(void){return 9;}')]:
            (self.root/(name+'.c')).write_text(source)
            self.run_tool(['clang-18','--target='+target,'-O2','-flto=thin','-c',name+'.c','-o',name+'.o'])
        (self.root/'libb.a').unlink(missing_ok=True)
        self.run_tool(['llvm-ar',*(['--format=darwin'] if darwin else []),'rcsT' if thin else 'rcs','libb.a','b.o','c.o'])
    def compare(self,port,flags):
        snapshots=[]
        for reference in [True,False]:
            for pattern in ['*.thinlto.bc','*.imports']:
                for path in self.root.glob(pattern):path.unlink()
            (self.root/'idx').unlink(missing_ok=True)
            binary=reference_lld(port) if reference else BINARY.with_name({'ld.lld':'bald-elf','ld64.lld':'bald-macho','wasm-ld':'bald-wasm'}[port])
            alias=self.root/port;alias.unlink(missing_ok=True);alias.symlink_to(binary)
            args=([reference_lld(port)] if reference else [alias,'--no-fork'] if port!='wasm-ld' else [alias])
            self.run_tool([*args,*flags,'--thinlto-index-only=idx','--thinlto-emit-imports-files','-o','out'])
            ids=(self.root/'idx').read_text().splitlines()
            companions={path.name for path in self.root.glob('*.thinlto.bc')}
            imports={path.name:path.read_text().splitlines() for path in self.root.glob('*.imports')}
            for module in ids:
                self.assertIn(module+'.thinlto.bc',companions)
                self.assertIn(module+'.imports',imports)
                self.run_tool(['llvm-bcanalyzer','--dump',module+'.thinlto.bc'])
            snapshots.append((ids,companions,imports))
        self.assertEqual(*snapshots)
        return snapshots[-1][0]
    def test_elf_regular_and_thin_archive_indices_are_consumable(self):
        for thin in [False,True]:
            with self.subTest(thin=thin):
                self.fixture('x86_64-linux-gnu',thin=thin)
                (self.root/'start.s').write_text('.text\n.globl _start\n_start:call f\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
                self.run_tool(['clang-18','-c','start.s','-o','start.o'])
                ids=self.compare('ld.lld',['-plugin','/usr/lib/llvm-18/lib/LLVMgold.so','start.o','a.o','libb.a'])
                for module in ids:
                    if module!='a.o':shutil.copyfile(self.root/'b.o',self.root/module)
                native=[]
                for index,module in enumerate(ids):
                    output='native'+str(index)+'.o'
                    self.run_tool(['clang-18','-c','-x','ir',module,'-fthinlto-index='+module+'.thinlto.bc','-o',output]);native.append(output)
                (self.root/'start.s').write_text('.text\n.globl _start\n_start:call f\nmov %eax,%edi\nmov $60,%eax\nsyscall\n')
                self.run_tool(['clang-18','-c','start.s','-o','start.o'])
                self.run_tool(['ld','start.o',*native,'-o','native-image'])
                result=subprocess.run([str(self.root/'native-image')],cwd=self.root,capture_output=True)
                self.assertEqual(result.returncode,6,result.stderr)
                (self.root/'libb.a').unlink()
    def test_wasm_archive_module_ids(self):
        self.fixture('wasm32-unknown-unknown')
        self.compare('wasm-ld',['--no-entry','--export=f','libb.a','a.o'])
    def test_macho_archive_ids_and_load_order(self):
        self.fixture('arm64-apple-macos11',darwin=True)
        base=['-arch','arm64','-platform_version','macos','11','11','-dylib']
        for inputs in [['-u','_b','libb.a','a.o'], ['libb.a','a.o'], ['a.o','libb.a'],
                       ['-force_load','libb.a','a.o']]:
            with self.subTest(inputs=inputs):self.compare('ld64.lld',base+inputs)

    def test_macho_transitive_archive_order_and_native_caller(self):
        for name,source in [('a','int b(int); int f(void){return b(2);}'),
                            ('b','int c(int); int b(int x){return c(x)+1;}'),
                            ('c','int c(int x){return x*3;}')]:
            (self.root/(name+'.c')).write_text(source)
            self.run_tool(['clang-18','--target=x86_64-apple-macos11','-O2','-flto=thin','-c',name+'.c','-o',name+'.o'])
        self.run_tool(['llvm-ar','--format=darwin','rcs','libb.a','b.o','c.o'])
        (self.root/'caller.c').write_text('int f(void); int call(void){return f();}')
        self.run_tool(['clang-18','--target=x86_64-apple-macos11','-c','caller.c','-o','caller.o'])
        base=['-arch','x86_64','-platform_version','macos','11','11','-dylib']
        for thin in [False,True]:
            if thin:
                (self.root/'libb.a').unlink()
                self.run_tool(['llvm-ar','rcsT','libb.a','b.o','c.o'])
            for inputs in [['libb.a','caller.o','a.o'], ['-u','_c','libb.a','caller.o','a.o'],
                           ['a.o','libb.a','caller.o']]:
                with self.subTest(thin=thin,inputs=inputs):self.compare('ld64.lld',base+inputs)

if __name__=='__main__':unittest.main()
