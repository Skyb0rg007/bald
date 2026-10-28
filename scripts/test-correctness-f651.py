#!/usr/bin/env python3
"""ARM/AArch64 purecode intersection and execute-only Thumb-v6M veneers."""
from pathlib import Path
import shutil
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary=Path(sys.argv.pop(1)).resolve()


def purecode(path):
    data=bytearray(path.read_bytes()); parsed=elf(path)
    bits=parsed['bits']; offset=struct.unpack_from('<Q' if bits==64 else '<I',data,40 if bits==64 else 32)[0]
    width=64 if bits==64 else 40
    count=struct.unpack_from('<H',data,60 if bits==64 else 48)[0]
    text_offset=parsed['sections']['.text'][0][4]
    for i in range(count):
        at=offset+i*width
        file_offset=struct.unpack_from('<Q' if bits==64 else '<I',data,at+(24 if bits==64 else 16))[0]
        if file_offset==text_offset:
            flags=struct.unpack_from('<Q' if bits==64 else '<I',data,at+8)[0]
            struct.pack_into('<Q' if bits==64 else '<I',data,at+8,flags|0x20000000)
    path.write_bytes(data)


class PureCode(Audit):
    def test_flag_is_intersection_and_pure_segments_execute_only(self):
        for target,code in [('aarch64-linux-gnu','ret'),('thumbv7m-none-eabi','bx lr')]:
            for mixed in [False,True]:
                first=self.obj('first','.globl _start\n_start: '+code+'\n',target)
                purecode(first)
                objects=[first]
                if mixed:objects.append(self.obj('second','.globl other\nother: '+code+'\n',target))
                for reference in [True,False]:
                    r,p=self.link('ld.lld',objects,reference=reference)
                    self.assertEqual(r.returncode,0,r.stderr)
                    output=elf(p)
                    self.assertEqual(bool(output['sections']['.text'][0][2]&0x20000000),not mixed,(target,mixed,reference))
                    text_addr=output['sections']['.text'][0][3]
                    load=next(row for row in output['programs'] if row[0]==1 and row[3]<=text_addr<row[3]+row[6])
                    self.assertEqual(load[1],5 if mixed else 1)

    def test_large_flag_controls_custom_x86_orphan_order(self):
        obj=self.obj('large','.globl _start\n_start: ret\n.data\n.quad 1\n.bss\n.space 8\n.section .lfoo,"awl",@progbits\n.quad 2\n.section .lbar,"al",@progbits\n.quad 3\n')
        for reference in [True,False]:
            r,p=self.link('ld.lld',[obj],reference=reference)
            self.assertEqual(r.returncode,0,r.stderr)
            output=elf(p)['sections']
            self.assertTrue(output['.lfoo'][0][2]&0x10000000)
            self.assertGreater(output['.lfoo'][0][3],output['.bss'][0][3])
            self.assertLess(output['.lbar'][0][3],output['.text'][0][3])

    def test_v6m_far_veneer_contains_no_literal_loads_and_runs(self):
        for filename,source in [('start','int far(void); void _start(void){register int r0 asm("r0")=far(); register int r7 asm("r7")=1;asm volatile("svc #0"::"r"(r0),"r"(r7));}'),('far','int far(void){return 42;}')]:
            path=self.root/(filename+'.c');path.write_text(source)
            self.checked(['clang','--target=thumbv6m-none-eabi','-mexecute-only','-O1','-fomit-frame-pointer','-c',path,'-o',self.root/(filename+'.o')])
        script=self.root/'layout.ld';script.write_text('SECTIONS { .text 0x10000 : { start.o(.text*) } .far 0x2100000 : { far.o(.text*) } }')
        for reference in [True,False]:
            r,p=self.link('ld.lld',[self.root/'start.o',self.root/'far.o'],['-T',script],reference=reference)
            self.assertEqual(r.returncode,0,r.stderr)
            text=elf(p)['sections']['.text'][1]
            for at in range(0,len(text)-1,2):
                half=struct.unpack_from('<H',text,at)[0]
                self.assertNotEqual(half&0xf800,0x4800,'execute-only thunk must not read a literal pool')
            if shutil.which('qemu-arm-static'):
                result=self.tool(['qemu-arm-static','-cpu','cortex-m3',p])
                self.assertEqual(result.returncode,42,result.stderr)


if __name__=='__main__':unittest.main()
