#!/usr/bin/env python3
"""ARM secure-entry import ABI and fixed-address range thunk regressions."""
import os
from pathlib import Path
import shutil
import struct
import subprocess
import sys
import tempfile
import unittest
BINARY=Path(sys.argv.pop(1)).resolve()
class Arm(unittest.TestCase):
    def setUp(self):
        self.tmp=tempfile.TemporaryDirectory(prefix='bald-secure-round2-')
        self.addCleanup(self.tmp.cleanup);self.root=Path(self.tmp.name)
    def tool(self,args,ok=True):
        r=subprocess.run(list(map(str,args)),cwd=self.root,capture_output=True,text=True,
            timeout=60,env=dict(os.environ,BALD_CACHE='0'))
        if ok:self.assertEqual(r.returncode,0,r.stderr)
        return r
    def secure(self,weak=False,sg=True):
        source='.syntax unified\n.cpu cortex-m33\n.thumb\n.text\n.globl _start\n.thumb_func\n_start:bl direct\nbl entry\nbx lr\n'
        source+=('.weak direct\n' if weak else '.globl direct\n')+'.globl __acle_se_direct\n.type direct,%function\n.type __acle_se_direct,%function\n.thumb_func\ndirect:'
        source+=('sg\n' if sg else 'nop\nnop\n')+'.thumb_func\n__acle_se_direct:bx lr\n.size direct,.-direct\n'
        source+='.globl entry,__acle_se_entry\n.type entry,%function\n.type __acle_se_entry,%function\n.thumb_func\nentry:\n__acle_se_entry:bx lr\n.size entry,.-entry\n.section .note.GNU-stack,"",%progbits\n'
        (self.root/'secure.s').write_text(source)
        self.tool(['clang','-target','thumbv8m.main-none-eabi','-c','secure.s','-o','secure.o'])
    def link(self,extra=(),ok=True):
        return self.tool([BINARY,'--no-fork','--cmse-implib','--section-start=.gnu.sgstubs=0x80000',
            '-e','_start','secure.o','-o','out',*extra],ok)
    def test_f968_direct_sg_entries_are_written_with_original_size(self):
        self.secure()
        self.link(['--out-implib=secure.lib'])
        symbols=self.tool(['readelf','-sW','secure.lib']).stdout
        direct=next(line.split() for line in symbols.splitlines() if line.endswith(' direct'))
        veneer=next(line.split() for line in symbols.splitlines() if line.endswith(' entry'))
        self.assertEqual(int(direct[2]),6,symbols)
        self.assertEqual(int(veneer[2]),8,symbols)
        self.assertEqual(direct[6],'ABS')
        self.link(['--in-implib=secure.lib','--out-implib=next.lib'])
        self.assertEqual(symbols,self.tool(['readelf','-sW','next.lib']).stdout)
    def test_f969_previous_entry_binding_and_sg_contract_are_checked(self):
        self.secure();self.link(['--out-implib=secure.lib'])
        r=self.tool([BINARY,'--in-implib=secure.lib','secure.o','-o','out'],ok=False)
        self.assertNotEqual(r.returncode,0);self.assertIn('--cmse-implib',r.stderr)
        self.secure(weak=True)
        r=self.link(['--in-implib=secure.lib'],ok=False)
        self.assertNotEqual(r.returncode,0);self.assertIn('visibility',r.stderr)
        self.secure(sg=False)
        r=self.link(['--in-implib=secure.lib'],ok=False)
        self.assertNotEqual(r.returncode,0);self.assertIn('non entry function',r.stderr)
    def test_f970_thunks_do_not_move_option_fixed_text(self):
        (self.root/'far.s').write_text('.syntax unified\n.cpu cortex-a9\n.thumb\n.text\n.globl _start\n.thumb_func\n_start:bl far\nmovs r0,#42\nmovs r7,#1\nsvc #0\n.section .far,"ax"\n.thumb_func\n.globl far\nfar:bx lr\n.section .note.GNU-stack,"",%progbits\n')
        self.tool(['clang','-target','armv7-linux-gnueabihf','-c','far.s','-o','far.o'])
        # A Thumb-only input is permitted halfword alignment, including at
        # option-fixed VMAs. Clang's default .text has stricter alignment.
        data=bytearray((self.root/'far.o').read_bytes())
        shoff=struct.unpack_from('<I',data,32)[0]
        count,strings=struct.unpack_from('<HH',data,48)
        names_offset=struct.unpack_from('<I',data,shoff+strings*40+16)[0]
        for i in range(count):
            name=struct.unpack_from('<I',data,shoff+i*40)[0]+names_offset
            if data[name:data.index(0,name)]==b'.text':struct.pack_into('<I',data,shoff+i*40+32,2)
        (self.root/'far.o').write_bytes(data)
        qemu=shutil.which('qemu-arm') or shutil.which('qemu-arm-static')
        for address in [0x10002,0x10004,0x10006,0x10008]:
            for lld in [False,True]:
                with self.subTest(address=hex(address),lld=lld):
                    self.tool([BINARY,*(['-flavor','gnu'] if lld else []),'--no-fork',
                        '-z','max-page-size=4096','-Ttext='+hex(address),'--section-start=.far=0x8000000','far.o','-o','far'])
                    symbols=self.tool(['readelf','-sW','far']).stdout
                    start=next(line.split() for line in symbols.splitlines() if line.endswith(' _start'))
                    self.assertEqual(int(start[1],16)&~1,address,symbols)
                    if qemu:
                        r=self.tool([qemu,self.root/'far'],ok=False)
                        self.assertEqual(r.returncode,42,r.stderr)
if __name__=='__main__':unittest.main()
