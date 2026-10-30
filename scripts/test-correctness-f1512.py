#!/usr/bin/env python3
"""GNU script claims of per-input dynamic relocations (F1512)."""
from pathlib import Path
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf, elf_symbols

Audit.binary=Path(sys.argv.pop(1)).resolve()

class DynamicRelocationInputs(Audit):
    def test_gnu_script_claims_only_the_target_inputs_relocations(self):
        obj=self.obj('dynamic', '.text\n.globl _start\n_start: ret\n.section .rt,"aw",@progbits\n.quad _start\n.quad tab\n.data\ntab: .quad _start\n')
        script=self.root/'dynamic.ld'
        script.write_text('SECTIONS { . = 0x10000; .text : { *(.text*) } .rt : { *(.rt) } .data : { *(.data*) } .rt_rel : { __rt_rel_start = .; *(.rel*.rt) __rt_rel_stop = .; } .rela.dyn : { *(.rela*) } }')
        for reference in (True,False):
            result,image=self.link('bald',[obj],['-pie','--no-dynamic-linker','-z','notext','-T',script],reference=reference)
            self.assertEqual(result.returncode,0,result.stderr.decode())
            parsed=elf(image)
            symbols=elf_symbols(parsed)
            self.assertEqual(symbols['__rt_rel_stop'][0]-symbols['__rt_rel_start'][0],48)
            row,data=parsed['sections']['.rt_rel']
            self.assertEqual(row[1],4)
            rt=parsed['sections']['.rt'][0]
            self.assertEqual([struct.unpack_from('<Q',data,i)[0] for i in (0,24)],[rt[3],rt[3]+8])
            self.assertEqual(parsed['sections']['.rela.dyn'][0][5],24)

if __name__=='__main__':unittest.main()
