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
 def test_shorter_names_and_regrowth_reuse_only_their_original_string_allocation(self):
  for triple,explicit in product(['x86_64-linux-gnu','aarch64-linux-gnu','aarch64_be-linux-gnu','i386-linux-gnu'],[False,True]):
   with self.subTest(triple=triple,explicit=explicit),tempfile.TemporaryDirectory(prefix='bald-file-width-') as directory:
    d=Path(directory);(d/'scratch').mkdir()
    def run(args,fresh=False):
     r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
     self.assertEqual(r.returncode,0,r.stderr.decode(errors='replace'));return r.stderr.decode(errors='replace')
    def build(name,value):
     (d/'edit.s').write_text(('.file "explicit.c"\n' if explicit else '')+'.text\n.globl _start\n_start:ret\n.data\n.local owned\nowned:.long '+str(value)+'\n')
     run(['clang','-target',triple,'-c','edit.s','-o',name])
    flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-e','_start']
    # Cache path fields currently retain their cold byte width. Vary basename
    # widths at a fixed full-path width to exercise the independent FILE repair.
    def path(basename):
     directory='d'*(128-len(basename));(d/directory).mkdir(exist_ok=True)
     return directory+'/'+basename
    original=path('a_long_original_owner_name.o');name=original;build(name,0);run([BINARY,*flags,name,'-o','out'])
    generation=(d/'cache').read_bytes()[44:60]
    for step,new in enumerate([path('x.o'),path('medium_owner.o'),path('y.o'),original,path('last.o')]):
     (d/name).rename(d/new);name=new
     log=run([BINARY,*flags,name,'-o','out']);self.assertIn('null-link:' if explicit else 'patch-link:',log,log)
     for value in [None,step+1]:
      if value is not None:
       build(name,value);self.assertIn('patch-link:',run([BINARY,*flags,name,'-o','out']))
      run([BINARY,*flags,name,'-o','scratch/full'],True)
      def symbols(path):return subprocess.check_output(['llvm-readelf','-sW',str(d/path)],text=True)
      self.assertEqual(symbols('out'),symbols('scratch/full'))
      for section in ['.text','.data']:
       for image,dump in [('out','warm.bin'),('scratch/full','full.bin')]:
        run(['llvm-objcopy','--dump-section',section+'='+dump,image,'scratch/dumped-image'])
       self.assertEqual((d/'warm.bin').read_bytes(),(d/'full.bin').read_bytes())
      self.assertEqual(generation,(d/'cache').read_bytes()[44:60])
      self.assertIn('null-link:',run([BINARY,*flags,name,'-o','out']))
    # Exceeding the sealed cold allocation must use a fresh full layout.
    excessive=path('an_owner_name_that_is_far_longer_than_the_original_allocation.o')
    (d/name).rename(d/excessive)
    log=run([BINARY,*flags,excessive,'-o','out'])
    if explicit:
     self.assertIn('null-link:',log)
     self.assertEqual(generation,(d/'cache').read_bytes()[44:60])
    else:
     self.assertNotIn('patch-link:',log)
     self.assertNotEqual(generation,(d/'cache').read_bytes()[44:60])
if __name__=='__main__':unittest.main()
