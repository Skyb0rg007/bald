#!/usr/bin/env python3
"""F707: neutralize allocated discarded unwind relocations without rejecting metadata."""
from pathlib import Path
import shutil
import sys
import unittest
from correctness_completion_support import Audit
from reference_lld import reference_lld

Audit.binary=Path(sys.argv.pop(1)).resolve()


class PartialUnwind(Audit):
    def test_duplicate_fdes_keep_the_gnu_and_lld_partial_link_contracts(self):
        for arch,body,reloc in [
                ('riscv64','addi sp,sp,-16\n.cfi_def_cfa_offset 16\naddi sp,sp,16\nret','R_RISCV_32_PCREL'),
                ('loongarch64','addi.d $sp,$sp,-16\n.cfi_def_cfa_offset 16\naddi.d $sp,$sp,16\njr $ra','R_LARCH_32_PCREL')]:
            assembler=shutil.which(arch+'-linux-gnu-as')
            linker=shutil.which(arch+'-linux-gnu-ld')
            self.assertIsNotNone(assembler);self.assertIsNotNone(linker)
            source=self.root/(arch+'.s');obj=source.with_suffix('.o')
            source.write_text('.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo:.cfi_startproc\n'+body+'\n.cfi_endproc\n')
            self.checked([assembler,source,'-o',obj])
            for flavor in ['bald','ld.lld']:
                reference=self.root/'reference.o'
                driver=linker if flavor=='bald' else reference_lld('ld.lld')
                self.checked([driver,'-r',obj,obj,'-o',reference])
                expected=(1,3) if flavor=='bald' else (2,0)
                reference_relocs=self.checked(['llvm-readelf','-r',reference]).decode()
                self.assertEqual((reference_relocs.count(reloc),reference_relocs.count('_NONE')),expected)
                for repeat in range(2):
                    image,route=self.compare(flavor,[obj,obj],['-r'])
                    relocs=self.checked(['llvm-readelf','-r',image]).decode()
                    self.assertEqual((relocs.count(reloc),relocs.count('_NONE')),expected,relocs)
                    if repeat:self.assertIn('null-link:',route)
                    # The partial image must remain consumable: the losing FDE
                    # cannot redirect its initial PC to the winning function.
                    final,result=self.link(flavor,[image],['-e','foo'],output='final')
                    self.assertEqual(final.returncode,0,final.stderr)
                    frames=self.checked(['readelf','-wf',result])
                    self.assertEqual(frames.count(b' FDE '),1,frames)

    def test_metadata_diagnostic_policy_does_not_change_neutralization(self):
        first=self.obj('first','.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo:ret\nnop\n')
        for holder in ['.mymeta','.debug_info','.gcc_except_table']:
            second=self.obj('second','.section .text.foo,"axG",@progbits,foo,comdat\n.globl foo\nfoo:ret\nlocal:nop\n.section '+holder+',""\n.quad local+7\n')
            for flavor in ['bald','ld.lld']:
                for reference in [True,False]:
                    result,_=self.link(flavor,[first,second],['-r'],reference=reference)
                    self.assertEqual(result.returncode==0,flavor=='ld.lld' or holder!='.mymeta',result.stderr)


if __name__=='__main__':unittest.main()
