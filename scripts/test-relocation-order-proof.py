#!/usr/bin/env python3
"""Sorted and shuffled relocation streams through relaxation and warm parsing."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
from correctness_elf_support import Elf

BINARY=Path(sys.argv.pop(1)).resolve()


class Ordering(unittest.TestCase):
    def test_allocated_order_proof_and_fallback_survive_widening_and_cache(self):
        forms=[('riscv64','qemu-riscv64-static','.option relax\n.globl _start\n_start: call f\ncall g\nli a7,93\necall\nf: li a0,7\nret\ng: li a0,7\nret\n'),
            ('riscv32','qemu-riscv32-static','.option relax\n.globl _start\n_start: call f\ncall g\nli a7,93\necall\nf: li a0,7\nret\ng: li a0,7\nret\n'),
            ('loongarch64','qemu-loongarch64-static','.globl _start\n_start: pcalau12i $a0,%pc_hi20(v)\naddi.d $a0,$a0,%pc_lo12(v)\nld.d $a0,$a0,0\nli.w $a7,93\nsyscall 0\n.data\nv: .quad 7\n')]
        with tempfile.TemporaryDirectory(prefix='bald-reloc-order-') as temporary:
            root=Path(temporary)
            for target,emulator,source in forms:
                with self.subTest(target=target):
                    asm=root/(target+'.s');asm.write_text(source);obj=asm.with_suffix('.o')
                    subprocess.run(['llvm-mc','-triple='+target,'-mattr=+relax','-filetype=obj',str(asm),'-o',str(obj)],check=True,capture_output=True)
                    image=Elf(obj);data=bytearray(image.data);changed=False
                    for h in image.headers:
                        if h[1]!=4:continue
                        groups={}
                        for at in range(h[4],h[4]+h[5],h[9]):
                            offset=struct.unpack_from(image.endian+('Q' if image.wide else 'I'),data,at)[0]
                            groups.setdefault(offset,[]).append(bytes(data[at:at+h[9]]))
                        if len(groups)<2:continue
                        data[h[4]:h[4]+h[5]]=b''.join(row for offset in sorted(groups,reverse=True) for row in groups[offset]);changed=True
                    self.assertTrue(changed)
                    shuffled=root/(target+'-shuffled.o');shuffled.write_bytes(data)
                    texts=[]
                    for path in (obj,shuffled):
                        for warm in (False,True):
                            out=root/'image';cache=root/('cache-'+target)
                            env={**os.environ,'BALD_CACHE':str(cache)}
                            result=subprocess.run(['ld.lld','--no-fork','--threads=1','-static','--image-base=0x10000',str(path),'-o',str(out)],executable=str(BINARY),capture_output=True,text=True,env=env)
                            self.assertEqual(result.returncode,0,result.stderr)
                            self.assertTrue(cache.is_file())
                            linked=Elf(out);texts.append(linked.section_bytes(linked.sections['.text']))
                            self.assertEqual(subprocess.run([emulator,str(out)],capture_output=True,timeout=10).returncode,7)
                    self.assertTrue(all(text==texts[0] for text in texts))


if __name__=='__main__':unittest.main()
