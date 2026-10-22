"""A relocation kind-only transition preserves scalar math and updates CET roots."""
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
class TypeOnly(unittest.TestCase):
 def test_type_only_call_reference_transitions(self):
  for storage,threading,interior in product(['object','archive','thin'],[False,True],[False,True]):
   with self.subTest(storage=storage,threading=threading,interior=interior),tempfile.TemporaryDirectory(prefix='bald-cet-type-') as directory:
    d=Path(directory);(d/'scratch').mkdir()
    def run(args,fresh=False):
     r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
     self.assertEqual(r.returncode,0,r.stderr.decode());return r.stderr.decode()
    (d/'fixed.s').write_text('.text\n.globl _start\n.type _start,@function\n_start:endbr64\ncall caller\nmovl %eax,%edi\nmovl $60,%eax\nsyscall\n.size _start,.-_start\n')
    (d/'edit.s').write_text('.section .text.caller,"ax"\n.globl caller\n.hidden caller\n.type caller,@function\ncaller:endbr64\ncall target\nret\n.size caller,.-caller\n.section .text.target,"ax"\n.globl target\n.hidden target\n.type target,@function\ntarget:endbr64\nmovl $7,%eax\nret\n.size target,.-target\n.data\n.quad 0\n')
    for name in ['fixed','edit']:run(['clang','-c',name+'.s','-o',name+'.o'])
    original=(d/'edit.o').read_bytes();sh=struct.unpack_from('<Q',original,40)[0];size,count,strings=struct.unpack_from('<HHH',original,58);names=struct.unpack_from('<Q',original,sh+strings*size+24)[0];rows=[]
    for i in range(count):
     at=sh+i*size;name=original[names+struct.unpack_from('<I',original,at)[0]:].split(b'\0')[0];rows.append((name,at))
    rela=next(at for name,at in rows if name==b'.rela.text.caller');rel=struct.unpack_from('<Q',original,rela+24)[0]
    self.assertEqual(struct.unpack_from('<I',original,rel+8)[0],4)
    data=next(at for name,at in rows if name==b'.data');marker=struct.unpack_from('<Q',original,data+24)[0]
    flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','fixed.o','edit.o' if storage=='object' else 'libedit.a']
    flags.append('--branch-to-branch' if threading else '--no-branch-to-branch')
    if interior:
     amended=bytearray(original);struct.pack_into('<q',amended,rel+16,0);original=bytes(amended)
    generation=None
    previous_kind=None
    for step,kind in enumerate([4,2,2,4,2,4,4]):
     current=bytearray(original);struct.pack_into('<I',current,rel+8,kind);struct.pack_into('<Q',current,marker,step);(d/'edit.o').write_bytes(current)
     if storage!='object':
      (d/'libedit.a').unlink(missing_ok=True);run(['llvm-ar','rcsT' if storage=='thin' else 'rcs','libedit.a','edit.o'])
     log=run([BINARY,*flags,'-o','out'])
     declined=step and interior and threading and kind!=previous_kind
     if step:
      if declined:self.assertNotIn('patch-link:',log,(storage,threading,interior,step,log))
      else:self.assertIn('patch-link:',log,(storage,threading,interior,step,log))
     previous_kind=kind
     run([BINARY,*flags,'-o','scratch/fresh'],True);run([CONTROL,*flags,'-o','scratch/control'],True)
     self.assertEqual((d/'out').read_bytes(),(d/'scratch/fresh').read_bytes(),(storage,step))
     self.assertEqual((d/'out').read_bytes(),(d/'scratch/control').read_bytes(),(storage,step))
     symbols=subprocess.check_output(['llvm-nm','--defined-only',d/'out'],text=True);target=int(next(line.split()[0] for line in symbols.splitlines() if line.split()[-1]=='target'),16)
     image=(d/'out').read_bytes();ph=struct.unpack_from('<Q',image,32)[0];entry_size,entries=struct.unpack_from('<HH',image,54)
     for i in range(entries):
      at=ph+i*entry_size
      if struct.unpack_from('<I',image,at)[0]!=1:continue
      offset,base,_,length=struct.unpack_from('<QQQQ',image,at+8)
      if base<=target<base+length:head=image[offset+target-base:offset+target-base+4];break
     else:self.fail('target is not file backed')
     self.assertEqual(head,bytes.fromhex('f30f1efa' if kind==2 else '0f1f4000'),(storage,step,head))
     self.assertEqual(subprocess.run([str(d/'out')]).returncode,7)
     self.assertIn('null-link:',run([BINARY,*flags,'-o','out']))
     now=(d/'cache').read_bytes()[44:60]
     if generation is None or declined:generation=now
     else:self.assertEqual(now,generation)
if __name__=='__main__':unittest.main()
