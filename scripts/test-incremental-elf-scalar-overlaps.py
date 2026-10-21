"""Scalar retargets preserve the full link's last-writer bytes and CET counts."""
import argparse,json,os,subprocess,tempfile
from pathlib import Path
parser=argparse.ArgumentParser();parser.add_argument('binary',type=Path);parser.add_argument('--output',type=Path);config=parser.parse_args();binary=str(config.binary.resolve());rows=[]
cases={
 'shadowed64':[(0,'R_X86_64_64','first',0),(0,'R_X86_64_64','g',0)],
 'both64':[(0,'R_X86_64_64','first',0),(0,'R_X86_64_64','last',0)],
 'upper64':[(0,'R_X86_64_64','first','addend'),(0,'R_X86_64_32','g',0)],
 'split64':[(0,'R_X86_64_64','first','addend'),(2,'R_X86_64_32','g',0)],
 'splitpc32':[(0,'R_X86_64_PC32','first',0),(2,'R_X86_64_64','g',0)],
 'unordered':[(8,'R_X86_64_64','g',0),(0,'R_X86_64_64','first','addend'),(4,'R_X86_64_32','g',0)],
 'disjoint':[(0,'R_X86_64_64','first',0),(8,'R_X86_64_64','last',0)],
 'nonallocated':[(0,'R_X86_64_64','first',0)],
}
fixed='.text\n.globl _start\n_start:mov $60,%eax\nxor %edi,%edi\nsyscall\n'+''.join(f'.section .text.{name},"ax"\n.globl {name}\n.type {name},@function\n{name}:endbr64\nret\n.size {name},.-{name}\n' for name in ['f','g','h'])+'.data\n.globl d\n.type d,@object\nd:.quad 7\n.size d,8\n'
for name,fields in cases.items():
 with tempfile.TemporaryDirectory(prefix='bald-scalar-ordered-') as tmp:
  d=Path(tmp);(d/'scratch').mkdir();env=dict(os.environ,BALD_CACHE=str(d/'cache'),RAYON_NUM_THREADS='1',BALD_THREADS='1')
  def run(args,fresh=False):
   result=subprocess.run(args,cwd=d,env=dict(env,BALD_CACHE='0') if fresh else env,capture_output=True,timeout=90)
   assert result.returncode==0,result.stderr.decode();return result.stderr.decode()
  flags=['--no-fork','--threads=1','--stats','--incremental','--build-id=sha1','-z','rewrite-endbr','-e','_start','input.o']
  for step,(first,last,addend) in enumerate([('f','g',0x1111111100000000),('h','f',0x2222222200000000),('f','g',0x1111111100000000)]):
   if name=='nonallocated' and step==0:first='d'
   body='.section .debug_refs,""\n' if name=='nonallocated' else '.data\n'
   body+='.globl pointer\npointer:\n'
   for offset,kind,symbol,value in fields:
    symbol=first if symbol=='first' else last if symbol=='last' else symbol;value=addend if value=='addend' else value
    body+=f'.reloc pointer+{offset}, {kind}, {symbol}+{value}\n'
   body+='.zero 16\n';(d/'input.s').write_text(fixed+body);run(['clang','-c','input.s','-o','input.o']);log=run([binary,*flags,'-o','out'])
   if step:assert 'patch-link:' in log,(name,step,log)
   run([binary,*flags,'-o','scratch/fresh'],True)
   assert (d/'out').read_bytes()==(d/'scratch/fresh').read_bytes(),(name,step,'fresh bytes differ')
   assert subprocess.run([str(d/'out')],cwd=d).returncode==0
   assert 'null-link:' in run([binary,*flags,'-o','out']),(name,step,'null declined')
   rows.append(dict(case=name,step=step,bytes_equal=True,native=not step or 'patch-link:' in log))
if config.output:config.output.write_text(json.dumps(rows,indent=2)+'\n')
print(f'all{len(rows)} ordered-overlap/nonallocated/native/fresh/null generations passed')
