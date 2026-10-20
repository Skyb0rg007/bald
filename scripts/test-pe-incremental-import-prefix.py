"""Native CODE import roles are independent of the raw exported spelling."""
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import unittest
BINARY=str(Path(sys.argv.pop(1)).resolve())
CONTROL=str(Path(sys.argv.pop(1)).resolve())
class ImportPrefix(unittest.TestCase):
 def test_code_import_prefix_roles(self):
  for arch,machine in [('x86_64',0x8664),('i686',0x14c),('aarch64',0xaa64)]:
   for initial,debug in [(mode,debug) for mode in ['none','iat'] for debug in [False,True]]:
    with self.subTest(arch=arch,initial=initial,debug=debug),tempfile.TemporaryDirectory(prefix='bald-import-prefix-') as directory:
     d=Path(directory);(d/'scratch').mkdir();pre='_' if arch=='i686' else '';width=4 if pre else 8;ptr='.long' if pre else '.quad'
     def run(args,fresh=False):
      r=subprocess.run(args,cwd=d,env=dict(os.environ,BALD_CACHE='0' if fresh else str(d/'cache'),RAYON_NUM_THREADS='1'),capture_output=True,timeout=90)
      self.assertEqual(r.returncode,0,r.stderr.decode());return r.stderr.decode()
     names=b'__imp_api\0sample.dll\0';(d/'import.obj').write_bytes(struct.pack('<HHHHIIHH',0,65535,0,machine,0,len(names),0,4)+names)
     run(['llvm-ar','rcs','import.lib','import.obj'])
     flags=['--no-fork','--threads=1','--stats','/incremental','/nodefaultlib','/entry:entry','/subsystem:console','/safeseh:no','/opt:noref','/debug:symtab','edit.obj','import.lib']
     if debug:flags.append('/debug:full')
     for step in range(7):
      # Keep an IAT user once introduced; full CODE import retirement
      # has a separate lifecycle proof and regression fixture.
      active=(step>0 if initial=='none' else step%3!=0);has_iat=initial=='iat' or active
      source=f'.text\n.globl {pre}entry\n{pre}entry:ret\n.data\n{ptr} '+('__imp___imp_api' if has_iat else '0')+f'\n{ptr} '+('__imp_api' if active else '0')+f'\n.long {step}\n'
      (d/'edit.s').write_text(source);run(['clang','-target',arch+'-pc-windows-msvc','-c','edit.s','-o','edit.obj'])
      log=run([BINARY,*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])]);run([CONTROL,*flags,'/out:scratch/control.exe',*(['/pdb:scratch/control.pdb'] if debug else [])],True)
      def image(path):
       data=path.read_bytes();pe=struct.unpack_from('<I',data,60)[0];opt=pe+24;table=opt+struct.unpack_from('<H',data,pe+20)[0]
       base=int.from_bytes(data[opt+(28 if width==4 else 24):opt+32],'little')
       sections=[]
       for i in range(struct.unpack_from('<H',data,pe+6)[0]):
        at=table+40*i;size,rva,raw,offset=struct.unpack_from('<IIII',data,at+8);sections.append((data[at:at+8].rstrip(b'\0'),rva,size,offset))
       def read(rva,size):
        for _,start,length,offset in sections:
         if start<=rva and rva+size<=start+length:return data[offset+rva-start:offset+rva-start+size]
        self.fail(f'unmapped {rva:x}')
       rva=next(r for name,r,_,_ in sections if name==b'.data');values=[int.from_bytes(read(rva+i*width,width),'little') for i in range(2)]
       table,count=struct.unpack_from('<II',data,pe+12)
       self.assertGreater(count,0)
       strings=data[table+18*count:];rows={};index=0
       while index<count:
        row=data[table+18*index:table+18*(index+1)]
        name=(row[:8].rstrip(b'\0') if row[:4]!=b'\0'*4 else strings[struct.unpack_from('<I',row,4)[0]:].split(b'\0')[0])
        rows[name]=struct.unpack_from('<H',row,14)[0];index+=1+row[17]
       if active:
        self.assertEqual(rows.get(b'__imp_api'),0x20)
        self.assertEqual(rows.get(b'__imp___imp_api'),0)
        self.assertNotEqual(values[0],values[1],(arch,initial,step,'IAT and CODE must differ',values))
        thunk=read(values[1]-base,16)
        if arch=='aarch64':self.assertEqual(thunk[8:12],bytes.fromhex('00021fd6'))
        else:self.assertEqual(thunk[:2],b'\xff\x25')
       return [v!=0 for v in values]
      self.assertEqual(image(d/'out.exe'),image(d/'scratch/control.exe'))
      if debug and active:
       dump=subprocess.check_output(['llvm-pdbutil','dump','-publics','out.pdb'],cwd=d,text=True)
       self.assertRegex(dump,r'`__imp_api`\s+flags = function')
       self.assertRegex(dump,r'`__imp___imp_api`\s+flags = none')
      if step:self.assertIn('patch-link:',log,(arch,initial,step,log))
      self.assertIn('null-link:',run([BINARY,*flags,'/out:out.exe',*(['/pdb:out.pdb'] if debug else [])]))
if __name__=='__main__':unittest.main()
