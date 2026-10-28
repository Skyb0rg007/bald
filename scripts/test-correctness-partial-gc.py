#!/usr/bin/env python3
"""Dead undefined declarations and unwind records must not escape ELF GC."""
from pathlib import Path
import os
import re
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf
from reference_lld import reference_lld
BINARY=Path(sys.argv.pop(1)).resolve()
class PartialGc(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='bald-partial-gc-');self.root=Path(self.tmp.name)
        self.addCleanup(self.tmp.cleanup)
    def run_cmd(self,args):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,text=True,timeout=60,
                         env=dict(os.environ,BALD_CACHE='0'))
        self.assertEqual(r.returncode,0,r.stderr);return r
    def assemble(self,name,source):
        (self.root/(name+'.s')).write_text(source)
        self.run_cmd(['as',name+'.s','-o',name+'.o'])
    def fixture(self):
        # A dead FDE lies between a retained CIE and a live FDE, so simply
        # deleting bytes leaves the live FDE's CIE back-reference incorrect.
        self.assemble('a','.section .text.drop,"ax"\n.globl drop\n.weak weak_dead\n'
                      'drop:.cfi_startproc\ncall undef_fn\ncall weak_dead\nret\n.cfi_endproc\n'
                      '.section .text.keep,"ax"\n.globl keep\n.weak weak_live\n'
                      'keep:.cfi_startproc\nret\n.quad weak_live\n.cfi_endproc\n'
                      '.section .note.GNU-stack,"",@progbits\n')
    def fdes(self,name):
        return len(re.findall(r'\bFDE\b',self.run_cmd(['readelf','-wf',name]).stdout))
    def test_partial_gc_does_not_trigger_dead_archive_member(self):
        self.fixture();self.assemble('member','.globl undef_fn,keep\nundef_fn:ret\nkeep:ret\n')
        self.run_cmd(['ar','rcs','libdead.a','member.o'])
        for driver in [[BINARY,'-flavor','gnu'],[reference_lld('ld.lld')]]:
            with self.subTest(driver=str(driver)):
                self.run_cmd([*driver,'-r','--gc-sections','-e','keep','a.o','-o','part.o'])
                syms=Elf(self.root/'part.o').symbols()
                self.assertNotIn('undef_fn',syms);self.assertNotIn('weak_dead',syms)
                self.assertIn('weak_live',syms);self.assertEqual(self.fdes('part.o'),1 if Path(driver[0]) == BINARY else 0)
                self.run_cmd([*driver,'-e','keep','part.o','libdead.a','-o','out'])
                self.assertEqual(self.fdes('out'),1 if Path(driver[0]) == BINARY else 0)
                self.assertNotIn('undef_fn',Elf(self.root/'out').symbols())
    def test_partial_gnu_keeps_undefineds_and_no_gc_keeps_fdes(self):
        self.fixture()
        for driver in [[BINARY],['ld']]:
            with self.subTest(driver=str(driver)):
                self.run_cmd([*driver,'-r','--gc-sections','-e','keep','a.o','-o','part.o'])
                self.assertIn('undef_fn',Elf(self.root/'part.o').symbols())
                self.assertEqual(self.fdes('part.o'),1)
        for driver in [[BINARY],[BINARY,'-flavor','gnu'],[reference_lld('ld.lld')]]:
            self.run_cmd([*driver,'-r','a.o','-o','part.o'])
            self.assertIn('undef_fn',Elf(self.root/'part.o').symbols());self.assertEqual(self.fdes('part.o'),2)
    def test_final_gc_personalities_and_forced_undefineds(self):
        self.fixture()
        for driver in [[BINARY],[BINARY,'-flavor','gnu'],['ld'],[reference_lld('ld.lld')]]:
            with self.subTest(driver=str(driver)):
                self.run_cmd([*driver,'--gc-sections','-e','keep','a.o','-o','out'])
                syms=Elf(self.root/'out').symbols()
                self.assertNotIn('undef_fn',syms);self.assertNotIn('weak_dead',syms)
                if driver[0] != 'ld': self.assertIn('weak_live',syms)
        for driver in [[BINARY,'-flavor','gnu'],[reference_lld('ld.lld')]]:
            self.run_cmd([*driver,'-r','--gc-sections','-e','keep','-u','undef_fn','a.o','-o','part.o'])
            self.assertNotIn('undef_fn',Elf(self.root/'part.o').symbols())
    def test_dead_cie_personality_is_removed_and_multiple_inputs_remap(self):
        self.assemble('dead','.section .text.dead,"ax"\n.globl dead\n'
                      'dead:.cfi_startproc\n.cfi_personality 0x9b,dead_personality\nret\n.cfi_endproc\n')
        self.fixture()
        self.assemble('b','.section .text.keep2,"ax"\n.globl keep2\nkeep2:.cfi_startproc\nret\n.cfi_endproc\n')
        for driver in [[BINARY,'-flavor','gnu'],[reference_lld('ld.lld')]]:
            with self.subTest(driver=str(driver)):
                self.run_cmd([*driver,'-r','--gc-sections','-e','keep','-u','keep2','dead.o','a.o','b.o','-o','part.o'])
                self.assertNotIn('dead_personality',Elf(self.root/'part.o').symbols())
                self.assertEqual(self.fdes('part.o'),2 if Path(driver[0]) == BINARY else 0)
                self.run_cmd([*driver,'-e','keep','part.o','-o','out']);self.assertEqual(self.fdes('out'),2 if Path(driver[0]) == BINARY else 0)
    def test_unwind_compaction_preserves_elf_class_and_byte_order(self):
        for triple,ret in [('i386-linux-gnu','ret'),('powerpc64-linux-gnu','blr')]:
            with self.subTest(triple=triple):
                source=''
                for name in ['drop','keep']:
                    source+=f'.section .text.{name},"ax"\n.globl {name}\n{name}:.cfi_startproc\n{ret}\n.cfi_endproc\n'
                (self.root/'cross.s').write_text(source)
                self.run_cmd(['llvm-mc','-triple='+triple,'-filetype=obj','cross.s','-o','cross.o'])
                self.run_cmd([BINARY,'-flavor','gnu','-r','--gc-sections','-e','keep','cross.o','-o','part.o'])
                self.assertEqual(self.fdes('part.o'),1)
                self.run_cmd([BINARY,'-flavor','gnu','-e','keep','part.o','-o','out'])
                self.assertEqual(self.fdes('out'),1)

    def test_final_strong_undefined_without_a_weak_declaration(self):
        self.assemble('strong','.section .text.keep,"ax"\n.globl keep\nkeep:ret\n'
                      '.section .text.drop,"ax"\n.globl drop\ndrop:call undef_fn\nret\n')
        for driver in [[BINARY],[BINARY,'-flavor','gnu'],['ld'],[reference_lld('ld.lld')]]:
            self.run_cmd([*driver,'--gc-sections','-e','keep','strong.o','-o','out'])
            self.assertNotIn('undef_fn',Elf(self.root/'out').symbols())

if __name__=='__main__':unittest.main()
