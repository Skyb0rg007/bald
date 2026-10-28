#!/usr/bin/env python3
"""GC-only candidate filtering preserves live undefined and relocation symbols."""
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf
from reference_lld import reference_lld

BINARY=Path(sys.argv.pop(1)).resolve()
REFERENCE=reference_lld('ld.lld')


class Candidates(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory(prefix='bald-gc-candidates-');self.addCleanup(temp.cleanup);self.root=Path(temp.name)

    def asm(self,name,source):
        path=self.root/(name+'.s');path.write_text(source);out=path.with_suffix('.o')
        self.run_cmd(['as',str(path),'-o',str(out)]);return out

    def run_cmd(self,args,tool=None):
        result=subprocess.run(list(map(str,args)),executable=str(tool) if tool else None,capture_output=True,text=True,env={**os.environ,'BALD_CACHE':'0'},timeout=30)
        self.assertEqual(result.returncode,0,result.stderr)

    def link(self,tool,inputs,*flags,mode='ld.lld',label='out'):
        out=self.root/label;self.run_cmd([mode,*flags,*inputs,'-o',out],tool);return Elf(out)

    def test_emit_relocs_retains_referenced_globals_outside_keep_list(self):
        obj=self.asm('main','.section .text.start,"ax"\n.globl _start\n.weak weak_live\n_start: call live\n.quad weak_live\nret\n.section .text.live,"ax"\n.globl live\nlive: ret\n.section .text.dead,"ax"\n.weak weak_dead\n.quad weak_dead\n')
        keep=self.root/'keep';keep.write_text('_start\n')
        for tool in (REFERENCE,BINARY):
            image=self.link(tool,[obj],'--gc-sections','--emit-relocs','--retain-symbols-file='+str(keep))
            symbols=image.symbols();self.assertIn('_start',symbols);self.assertIn('live',symbols);self.assertIn('weak_live',symbols)
            self.assertNotIn('weak_dead',symbols)

    def test_imports_already_in_dynsym_survive_skipped_file(self):
        provider=self.asm('provider','.globl imported\n.type imported,@function\nimported: ret\n')
        self.link(REFERENCE,[provider],'-shared',label='provider.so');dso=self.root/'provider.so'
        main=self.asm('entry','.globl _start\n_start: call imported\nret\n')
        dead=self.asm('dead','.section .text.dead,"ax"\n.weak dead_weak\n.quad dead_weak\n')
        for mode in ('ld','ld.lld'):
            image=self.link(BINARY,[main,dead,dso],'--gc-sections',mode=mode)
            self.assertIn('imported',image.symbols());self.assertIn('imported',image.symbols(dynamic=True));self.assertNotIn('dead_weak',image.symbols())
        reference=self.link(REFERENCE,[main,dead,dso],'--gc-sections')
        self.assertIn('imported',reference.symbols());self.assertNotIn('dead_weak',reference.symbols())


if __name__=='__main__':unittest.main()
