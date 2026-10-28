#!/usr/bin/env python3
"""Thumb-only PLT/IPLT runtime and GNU LoongArch PCALA function routing."""
from pathlib import Path
import shutil
import struct
import sys
import unittest
from correctness_completion_support import Audit, elf

Audit.binary=Path(sys.argv.pop(1)).resolve()


class ArchitectureEntries(Audit):
    def test_f636_thumb_only_ifunc_runs_on_cortex_m3(self):
        source=self.root/'ifunc.c'
        source.write_text('''static int impl(int x){return x+1;}
static void *res(void){return (void*)impl;}
int f(int) __attribute__((ifunc("res")));
struct rel {unsigned off,info;};
extern struct rel __rel_iplt_start[],__rel_iplt_end[];
void _start(void){
for(struct rel *r=__rel_iplt_start;r<__rel_iplt_end;r++) {
unsigned *p=(unsigned*)r->off; *p=((unsigned(*)(void))*p)(); }
register int r0 asm("r0")=f(41); register int r7 asm("r7")=1;
asm volatile("svc #0"::"r"(r0),"r"(r7)); }
''')
        obj=self.root/'ifunc.o'
        self.checked(['clang','--target=thumbv7m-none-eabi','-O1','-fomit-frame-pointer','-c',source,'-o',obj])
        for reference in [True,False]:
            r,p=self.link('ld.lld',[obj],['-static'],reference=reference)
            self.assertEqual(r.returncode,0,r.stderr)
            if shutil.which('qemu-arm-static'):
                run=self.tool(['qemu-arm-static','-cpu','cortex-m3',p])
                self.assertEqual(run.returncode,42,run.stderr)
            table=elf(p)['sections']['.iplt'][1]
            self.assertEqual(table[8:14],bytes.fromhex('fc44dcf800f0'))

    def test_f636_thumb_plt_calls_without_state_change(self):
        source=self.root/'use.c';source.write_text('int ext(int); int g(int x){return ext(x)+1;}')
        obj=self.root/'use.o'
        self.checked(['clang','--target=thumbv7m-none-eabi','-fPIC','-O1','-c',source,'-o',obj])
        for reference in [True,False]:
            r,p=self.link('ld.lld',[obj],['-shared'],reference=reference)
            self.assertEqual(r.returncode,0,r.stderr)
            output=elf(p)
            plt=output['sections']['.plt'][1]
            self.assertEqual(len(plt),48)
            self.assertEqual(plt[:2],bytes.fromhex('00b5'))
            self.assertEqual(plt[40:46],bytes.fromhex('fc44dcf800f0'))
            text=output['sections']['.text'][1]
            self.assertNotEqual(struct.unpack_from('<H',text,6)[0]&0x1000,0,'BL must not become BLX')

    def test_f642_gnu_function_pcala_uses_plt_but_data_is_refused(self):
        source='.globl f\nf:\npcalau12i $a0,%pc_hi20(ext)\naddi.d $a0,$a0,%pc_lo12(ext)\njirl $ra,$a0,0\nret\n'
        caller=self.obj('caller',source,'loongarch64-linux-gnu')
        for function in [True,False]:
            definition='.text\n.type ext,@function\next: ret' if function else '.data\n.type ext,@object\next: .quad 1'
            obj=self.obj('provider','.globl ext\n'+definition+'\n','loongarch64-linux-gnu')
            r,library=self.link('ld.lld',[obj],['-shared'],output='libe.so',reference=True)
            self.assertEqual(r.returncode,0,r.stderr)
            r,p=self.link('bald',[caller,library],['-shared'])
            self.assertEqual(r.returncode==0,function,r.stderr)
            if function:
                output=elf(p); text_addr=output['sections']['.text'][0][3]
                hi,lo=struct.unpack_from('<II',output['sections']['.text'][1])
                high=(hi>>5)&0xfffff; high=high-(1<<20) if high&(1<<19) else high
                low=(lo>>10)&0xfff; low=low-4096 if low&2048 else low
                target=(text_addr&~4095)+(high<<12)+low
                plt=output['sections']['.plt'][0]
                self.assertTrue(plt[3]<=target<plt[3]+plt[5])


if __name__=='__main__':unittest.main()
