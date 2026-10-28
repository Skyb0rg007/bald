#!/usr/bin/env python3
"""Relaxing a partial object must preserve later input section alignment."""
from pathlib import Path
import re
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary=Path(sys.argv.pop(1)).resolve()


class PartialAlignment(Audit):
    def assemble(self,target,name,source,relax):
        path=self.root/(name+'.s');path.write_text(source)
        out=path.with_suffix('.o')
        features=('+relax' if relax else '-relax')+(',+c' if target.startswith('riscv') else '')
        self.checked(['llvm-mc','-triple='+target,'-mattr='+features,'-filetype=obj',path,'-o',out])
        return out

    def test_synthetic_padding_survives_partial_and_final_relaxation(self):
        for target in ['riscv32','riscv64','loongarch64']:
            code='call fc' if target.startswith('riscv') else 'pcalau12i $a0,%pc_hi20(fc)\n.reloc .-4,R_LARCH_RELAX\naddi.d $a0,$a0,%pc_lo12(fc)\n.reloc .-4,R_LARCH_RELAX'
            a=self.assemble(target,'a','.globl _start\n_start: '+code+'\n.p2align 4\nnop\n',True)
            b=self.assemble(target,'b','.p2align 6\n.globl fc\nfc: ret\n',False)
            for script in [False,True]:
                flags=['-r']
                if script:
                    layout=self.root/'layout.ld';layout.write_text('SECTIONS { .text : { *(.text) } }')
                    flags+=['-T',layout]
                for reference_partial in [True,False]:
                    r,partial=self.link('ld.lld',[a,b],flags,reference=reference_partial,output='partial.o')
                    self.assertEqual(r.returncode,0,(target,script,reference_partial,r.stderr))
                    records=self.checked(['llvm-readelf','-r',partial]).decode()
                    self.assertEqual(records.count('R_RISCV_ALIGN' if target.startswith('riscv') else 'R_LARCH_ALIGN'),2)
                    for reference_final in [True,False]:
                        r,image=self.link('ld.lld',[partial],reference=reference_final)
                        self.assertEqual(r.returncode,0,(target,script,reference_partial,reference_final,r.stderr))
                        symbols=self.checked(['llvm-nm',image]).decode()
                        address=int(re.search(r'(?m)^([0-9a-f]+) T fc$',symbols)[1],16)
                        self.assertEqual(address%64,0,(target,script,reference_partial,reference_final,hex(address)))
                    # A second partial link must preserve the inserted record,
                    # rather than adding or dropping padding at its boundary.
                    r,again=self.link('ld.lld',[partial],['-r'],reference=reference_partial,output='again.o')
                    self.assertEqual(r.returncode,0,r.stderr)
                    r,image=self.link('ld.lld',[again],reference=True)
                    self.assertEqual(r.returncode,0,r.stderr)
                    symbols=self.checked(['llvm-nm',image]).decode()
                    self.assertEqual(int(re.search(r'(?m)^([0-9a-f]+) T fc$',symbols)[1],16)%64,0)

    def test_nonrelaxable_inputs_keep_ordinary_alignment_without_extra_records(self):
        for target in ['riscv32','riscv64','loongarch64']:
            a=self.assemble(target,'fixed-a','.globl _start\n_start: nop\n',False)
            b=self.assemble(target,'fixed-b','.p2align 6\n.globl fc\nfc: ret\n',False)
            addresses=[]
            for reference in [False,True]:
                result,image=self.link('ld.lld',[a,b],['-r'],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                records=self.checked(['llvm-readelf','-r',image]).decode()
                self.assertNotIn('R_RISCV_ALIGN' if target.startswith('riscv') else 'R_LARCH_ALIGN',records)
                symbols=self.checked(['llvm-nm',image]).decode()
                addresses.append(int(re.search(r'(?m)^([0-9a-f]+) T fc$',symbols)[1],16))
            self.assertEqual(addresses,[64,64])


if __name__=='__main__':unittest.main()
