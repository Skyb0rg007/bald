"""Non-executable relative address fields keep indirect branch landing pads."""
import os
from itertools import product
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
BINARY=str(Path(sys.argv.pop(1)).resolve())
CONTROL=str(Path(sys.argv.pop(1)).resolve())
class DataReferences(unittest.TestCase):
 def test_relative_data_address_keeps_landing_pad(self):
  for storage,threading in product(['object','archive','thin'],[False,True]):
   with self.subTest(storage=storage,threading=threading),tempfile.TemporaryDirectory(prefix='bald-cet-data-') as directory:
    d=Path(directory);(d/'scratch').mkdir()
    def run(args,fresh=False):
     r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
     self.assertEqual(r.returncode,0,r.stderr.decode());return r.stderr.decode()
    flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','--branch-to-branch' if threading else '--no-branch-to-branch','-e','_start','edit.o' if storage=='object' else 'libedit.a']
    cet=[*flags,'-z','rewrite-endbr']
    generation=None
    for step,kind in enumerate([4,2,2,4,2,4,4]):
     source=f'''.text
 .globl _start
 .type _start,@function
 _start:endbr64
 leaq pointer(%rip),%rcx
 movslq (%rcx),%rax
 addq %rcx,%rax
 call *%rax
 movl %eax,%edi
 movl $60,%eax
 syscall
 .size _start,.-_start
 .section .text.target,"ax"
 .globl target
 .hidden target
 .type target,@function
 target:endbr64
 movl $7,%eax
 ret
 .size target,.-target
 .section .data.address,"aw"
 pointer:.long 0
 .reloc pointer,{'R_X86_64_PLT32' if kind==4 else 'R_X86_64_PC32'},target
 .section .data.marker,"aw"
 .quad {step}
 '''
     (d/'edit.s').write_text(source);run(['clang','-c','edit.s','-o','edit.o'])
     if storage!='object':
      (d/'libedit.a').unlink(missing_ok=True);run(['llvm-ar','rcsT' if storage=='thin' else 'rcs','libedit.a','edit.o'])
     log=run([BINARY,*cet,'-o','out']);run([CONTROL,*flags,'-o','scratch/control'],True)
     image=(d/'out').read_bytes();symbols=subprocess.check_output(['llvm-nm','--defined-only',d/'out'],text=True);target=int(next(line.split()[0] for line in symbols.splitlines() if line.split()[-1]=='target'),16)
     ph=struct.unpack_from('<Q',image,32)[0];entry_size,count=struct.unpack_from('<HH',image,54)
     for i in range(count):
      at=ph+i*entry_size
      if struct.unpack_from('<I',image,at)[0]!=1:continue
      offset,base,_,length=struct.unpack_from('<QQQQ',image,at+8)
      if base<=target and target+4<=base+length:head=image[offset+target-base:offset+target-base+4];break
     else:self.fail('target is not file backed')
     self.assertEqual(head,bytes.fromhex('f30f1efa'),'a data-derived indirect target needs ENDBR64')
     self.assertEqual(image,(d/'scratch/control').read_bytes())
     self.assertEqual(subprocess.run([str(d/'out')]).returncode,7)
     if step:self.assertIn('patch-link:',log)
     self.assertIn('null-link:',run([BINARY,*cet,'-o','out']))
     now=(d/'cache').read_bytes()[44:60]
     if generation is None:generation=now
     else:self.assertEqual(now,generation)
if __name__=='__main__':unittest.main()
