#!/usr/bin/env python3
"""Linker-script expression provenance and empty output addresses."""
import struct
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit, elf

class Assigned(Audit):
    def test_f959_gnu_pic_relocations_follow_symbol_section(self):
        names=['x0','x3','x4','x10','x11','x12','x13','x15','x18']
        obj=self.obj('pointers','.globl _start,dv\n_start: ret\n.data\ndv: .quad 0\n'+''.join('.quad '+name+'\n' for name in names))
        script=self.root/'symbols.ld'
        script.write_text('_d_start = ADDR(.data); x0 = ADDR(.data) & ~0xfff; x3 = ALIGN(_d_start, 0x1000); x4 = _d_start | 7; x10 = _d_start + 0; x11 = 0x1000 + _d_start; x12 = -(-_d_start); x13 = ~~_d_start; x15 = _d_start ? _d_start : 0; x18 = _d_start ^ 0;')
        for mode in [['-pie'],['-shared','-Bsymbolic']]:
            for reference in [True,False]:
                result,image=self.link('bald',[obj,script],mode,reference=reference)
                self.assertEqual(result.returncode,0,(reference,result.stderr))
                parsed=elf(image)
                data=parsed['sections']['.data'][0][3]
                output=self.checked(['readelf','-sW',image]).decode()
                for name in names:
                    rows=[line.split() for line in output.splitlines() if line.split() and line.split()[-1]==name]
                    self.assertTrue(rows,output)
                    for row in rows:
                        self.assertEqual(row[-2]=='ABS', name not in ['x12','x13'],row)
                reloc=self.checked(['readelf','-rW',image]).decode()
                relative={int(line.split()[0],16) for line in reloc.splitlines() if 'R_X86_64_RELATIVE' in line}
                self.assertEqual({i for i in range(len(names)) if data+8*(i+1) in relative},{5,6},reloc)

    def test_f958_empty_at_output_preserves_address_before_align(self):
        obj=self.obj('empty','.globl _start\n_start: ret\n.section .rodata,"a"\n.quad 1\n.data\n.quad 2\n')
        script=self.root/'empty.ld'
        script.write_text('PHDRS { text PT_LOAD FLAGS(5); } SECTIONS { . = 0x401000; .text : AT(ADDR(.text) - 0x400000) { *(.text*) } :text __ex_table : AT(ADDR(__ex_table) - 0x400000) { __s = .; } :text . = ALIGN(0x1000); .rodata : AT(ADDR(.rodata) - 0x400000) { *(.rodata*) } }')
        for flavor in ['bald','ld.lld']:
            for reference in [True,False]:
                result,image=self.link(flavor,[obj],['-T',script],reference=reference)
                self.assertEqual(result.returncode,0,(flavor,reference,result.stderr))
                parsed=elf(image)
                self.assertEqual(parsed['sections']['.rodata'][0][3],0x402000)

if __name__=='__main__':
    Assigned.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
