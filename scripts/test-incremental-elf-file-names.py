"""Synthesized FILE records follow their owning object through input renames."""
from itertools import product
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
BINARY=str(Path(sys.argv.pop(1)).resolve())
CONTROL=str(Path(sys.argv.pop(1)).resolve())
class Names(unittest.TestCase):
 def test_owned_file_names_and_explicit_file_records(self):
  for triple,explicit in product(['x86_64-linux-gnu','aarch64-linux-gnu','aarch64_be-linux-gnu','i386-linux-gnu'],[False,True]):
   with self.subTest(triple=triple,explicit=explicit),tempfile.TemporaryDirectory(prefix='bald-file-name-') as directory:
    d=Path(directory);(d/'scratch').mkdir()
    def run(args,fresh=False):
     r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
     self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
    def build(value,name):
     file='.file "explicit.c"\n' if explicit else ''
     # The local data symbol forces a FILE record on every target.
     (d/'edit.s').write_text(file+'.text\n.globl _start\n_start: ret\n.data\n.local owned\nowned: .long '+str(value)+'\n')
     run(['clang','-target',triple,'-c','edit.s','-o',name])
    flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-e','_start']
    build(0,'aaaa.o');run([BINARY,*flags,'aaaa.o','-o','out'])
    generation=(d/'cache').read_bytes()[44:60];name='aaaa.o'
    for step,new in enumerate(['peer.o','zzzz.o','aaaa.o','peer.o']):
     (d/name).rename(d/new);name=new
     before=(d/'out').read_bytes();log=run([BINARY,*flags,name,'-o','out'])
     run([CONTROL,*flags,name,'-o','scratch/full'],True)
     self.assertEqual((d/'out').read_bytes(),(d/'scratch/full').read_bytes(),(triple,explicit,step,'rename'))
     self.assertIn('null-link:' if explicit else 'patch-link:',log,(triple,explicit,step,log))
     if explicit:self.assertEqual(before,(d/'out').read_bytes())
     self.assertIn('null-link:',run([BINARY,*flags,name,'-o','out']))
     # Rename and body drift also compose in one output/cache transaction.
     previous=name;name='next.o' if name!='next.o' else 'last.o'
     (d/previous).rename(d/name);build(step+1,name)
     log=run([BINARY,*flags,name,'-o','out']);self.assertIn('patch-link:',log,(triple,explicit,step,log))
     run([CONTROL,*flags,name,'-o','scratch/full'],True)
     self.assertEqual((d/'out').read_bytes(),(d/'scratch/full').read_bytes(),(triple,explicit,step,'dirty rename'))
     self.assertEqual(generation,(d/'cache').read_bytes()[44:60])
     self.assertIn('null-link:',run([BINARY,*flags,name,'-o','out']))
if __name__=='__main__':unittest.main()
