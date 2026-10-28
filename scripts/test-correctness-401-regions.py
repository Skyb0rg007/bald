#!/usr/bin/env python3
"""MEMORY region assignment and zero-sized synthetic LMA transitions."""
import sys
import unittest
from pathlib import Path
from correctness_completion_support import Audit,elf

class Regions(Audit):
    def test_f1001_gnu_segments_follow_assigned_regions(self):
        obj=self.obj('regions','.globl _start\n_start: nop\n.data\n.byte 1\n')
        script=self.root/'region.ld'
        for text_addr,data_addr,suffix,count in [('', 'ALIGN(1024)', '',2),('', 'ALIGN(1024)','> ram',1),('0x42000','ALIGN(1024)','',1)]:
            script.write_text('MEMORY { ram (wxa) : ORIGIN = 0x42000, LENGTH = 0x100000 } SECTIONS { .text '+text_addr+' : { *(.text*) } .data '+data_addr+' : { *(.data*) } '+suffix+' }')
            for reference in [True,False]:
                result,image=self.link('bald',[obj],['-T',script],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                loads=[p for p in elf(image)['programs'] if p[0]==1]
                self.assertEqual(len(loads),count,(text_addr,suffix,loads))
                if count==2:self.assertEqual([p[1] for p in loads],[5,6])

    def test_f1002_empty_backend_tables_do_not_reset_running_lma(self):
        script=self.root/'lma.ld'
        script.write_text('SECTIONS { . = 0x1000; .bbb : AT(0x2000) { *(.bbb) } .ccc : { *(.ccc) } }')
        for power in [2,3]:
            obj=self.obj('lma','.section .bbb,"a"\n.byte 2\n.section .ccc,"ax"\n.p2align '+str(power)+'\n.byte 4\n')
            for reference in [True,False]:
                result,image=self.link('bald',[obj],['-T',script],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                parsed=elf(image)
                addr=parsed['sections']['.ccc'][0][3]
                loads=[p for p in parsed['programs'] if p[0]==1 and p[3]<=addr<p[3]+p[6]]
                self.assertEqual(len(loads),1,loads)
                self.assertEqual(loads[0][4]+addr-loads[0][3],0x2000+(1<<power))

    def test_f1003_gnu_insert_stays_in_anchor_segment(self):
        obj=self.obj('insert','.globl _start\n_start: nop\n.data\n.byte 1\n.bss\n.zero 8\n')
        script=self.root/'insert.ld'
        for body,perm in [('.byte : { BYTE(0) }',6),('.code : { *(.extra) }',7)]:
            extra=self.obj('extra','.section .extra,"ax"\nnop\n')
            script.write_text('SECTIONS { '+body+' } INSERT AFTER .data;')
            for reference in [True,False]:
                result,image=self.link('bald',[obj,extra],['-T',script],reference=reference)
                self.assertEqual(result.returncode,0,result.stderr)
                parsed=elf(image)
                name='.byte' if perm==6 else '.code'
                data=parsed['sections']['.data'][0]
                section=parsed['sections'][name][0]
                self.assertEqual(section[3],data[3]+data[5])
                loads=[p for p in parsed['programs'] if p[0]==1 and p[3]<=section[3]<p[3]+p[6]]
                self.assertEqual(len(loads),1)
                self.assertEqual(loads[0][1],perm)
                bss=parsed['sections']['.bss'][0]
                self.assertGreaterEqual(loads[0][3]+loads[0][6],bss[3]+bss[5])

if __name__=='__main__':
    Regions.binary=Path(sys.argv.pop(1)).resolve()
    unittest.main()
